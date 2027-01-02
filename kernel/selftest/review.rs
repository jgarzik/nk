//! Tests for faults found by reading the code rather than by running
//! it: each failed before its fix.

use crate::io::exports::{IoAllocateMdl, IoFreeMdl, MmUnlockPages};
use crate::io::exports::{IoCreateDevice, IoDeleteDevice};
use crate::kcore::seh::STATUS_ACCESS_VIOLATION;
use crate::kcore::{irql, smp, thread, time, wait};
use crate::lib::bootinfo::BootInfo;
use crate::memory::pool;
use crate::object::exports::ObReferenceObjectByHandle;
use crate::object::exports::ObfDereferenceObject;
use crate::object::handle::{self};
use crate::object::object::{ExEventObjectType, PsThreadType};
use crate::test::{Group, Report, Slot};
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use nk_ntabi::io::{
    DEVICE_OBJECT, DRIVER_EXTENSION, DRIVER_OBJECT, IO_MODIFY_ACCESS, IO_READ_ACCESS,
    IO_WRITE_ACCESS, KERNEL_MODE, MDL, MDL_PAGES_LOCKED,
};
use nk_ntabi::ke::KEVENT;

pub(super) static GROUP: Group = Group {
    names: &[
        "ob.current-thread",
        "io.device-list",
        "io.device-vpb",
        "io.mdl.fixed-size",
        "io.open-delete",
        "thread.wake-at-dispatch",
        "work.queue-types",
        "work.driver-object",
        "ps.thread.no-handle",
        "ob.handle.open-close-race",
        "mm.probe-and-lock.read-only",
        "rtl.avl.directory-enum",
        "rtl.hashtable.sig-zero",
        "io.mdl.advance-mapped",
        "io.fs.filter-notify",
        "fsrtl.ecp.quota-flag",
        "io.cancel-file-open",
        "se.access-from-state.empty-sid",
        "ob.signal-wait.full-sem",
        "ob.auth.access-and-assign",
        "se.filter-token",
        "mm.session.arch-capability",
        "rtl.atom.win32-callout",
        "ps.win32.lifetime",
        "ob.partition-type",
        "ob.wait-multiple-abi",
        "io.fast-ioctl.user-probe",
        "io.thread-irp.cancel-pin",
        "io.wmi.query-block",
        "io.completion.timeout",
        "io.completion.wait",
        "io.alpc.receive-timeout",
        "io.alpc.driver-connect",
        "tm.reg-tx.lifecycle",
        "po.info.capabilities",
        "etw.trace.control",
        "ke.sync.audit",
        "ke.wait-packet.targets",
        "se.hardening.audit",
        "ob.audit",
        "io.audit",
        "mm.audit",
        "ps.audit",
        "tm.audit",
        "hal.audit",
    ],
    run,
    manual: false,
};

/// Another processor that is running, or this one if it is alone.
fn other_processor() -> usize {
    let me = crate::kcore::pcr::current_processor() as usize;
    (0..64)
        .find(|&cpu| cpu != me && smp::is_online(cpu))
        .unwrap_or(me)
}

/// `NtCurrentThread()` is a handle like any other to
/// `ObReferenceObjectByHandle`: it names the calling thread.
fn current_thread() -> Result<(), &'static str> {
    let pseudo = nk_ntabi::ob::Handle::CURRENT_THREAD;
    let me = thread::CurrentThread::current().ptr().cast::<c_void>();
    let mut object = core::ptr::null_mut();
    // SAFETY: the outputs are locals; the reference taken is given up.
    unsafe {
        if ObReferenceObjectByHandle(
            pseudo,
            0,
            PsThreadType.value(),
            0,
            &raw mut object,
            core::ptr::null_mut(),
        ) != 0
            || object != me
        {
            return Err("the current-thread handle does not name the calling thread");
        }
        ObfDereferenceObject(object);
        if ObReferenceObjectByHandle(
            pseudo,
            0,
            core::ptr::null(),
            0,
            &raw mut object,
            core::ptr::null_mut(),
        ) != 0
            || object != me
        {
            return Err("the current-thread handle needs a type to be named");
        }
        ObfDereferenceObject(object);
        let status = ObReferenceObjectByHandle(
            pseudo,
            0,
            ExEventObjectType.value(),
            0,
            &raw mut object,
            core::ptr::null_mut(),
        );
        if status as u32 != 0xC000_0024 || !object.is_null() {
            return Err("the current thread was handed out as an event");
        }
    }
    Ok(())
}

static DRIVER: AtomicPtr<DRIVER_OBJECT> = AtomicPtr::new(core::ptr::null_mut());
static GO: AtomicBool = AtomicBool::new(false);
static FINISHED: AtomicU32 = AtomicU32::new(0);
static FAILED: AtomicBool = AtomicBool::new(false);
const DEVICES: usize = 300;

fn create_devices(_: usize) {
    while !GO.load(Ordering::Acquire) {
        thread::yield_now();
    }
    for _ in 0..DEVICES {
        let mut device: *mut DEVICE_OBJECT = core::ptr::null_mut();
        // SAFETY: the test's driver object, alive until both creators
        // have finished.
        if unsafe {
            IoCreateDevice(
                DRIVER.load(Ordering::Acquire),
                0,
                core::ptr::null(),
                0x22,
                0,
                0,
                &raw mut device,
            )
        } != 0
        {
            FAILED.store(true, Ordering::Release);
        }
    }
    FINISHED.fetch_add(1, Ordering::AcqRel);
}

/// A disk device is created with a volume parameter block, as Windows
/// makes it (zeroed but for its type, its size and its device), which
/// `disk.sys` writes to; a device of a type nothing mounts on has
/// none. The block goes with its device.
fn device_vpb() -> Result<(), &'static str> {
    use nk_ntabi::io::{IO_TYPE_VPB, VPB};
    const FILE_DEVICE_DISK: u32 = 0x07;
    const FILE_DEVICE_UNKNOWN: u32 = 0x22;
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let driver = pool::alloc_zeroed(size, u32::from_le_bytes(*b"Test")).cast::<DRIVER_OBJECT>();
    if driver.is_null() {
        return Err("no memory for a driver object");
    }
    let before = pool::usage_excluding_workers().blocks;
    let mut verdict = Ok(());
    for (kind, expected) in [(FILE_DEVICE_DISK, true), (FILE_DEVICE_UNKNOWN, false)] {
        let mut device: *mut DEVICE_OBJECT = core::ptr::null_mut();
        // SAFETY: the test's driver object; the device made is read
        // and deleted here.
        unsafe {
            if IoCreateDevice(driver, 0, core::ptr::null(), kind, 0, 0, &raw mut device) != 0 {
                verdict = Err("a device could not be created");
                break;
            }
            let vpb = (*device).Vpb.cast::<VPB>();
            if vpb.is_null() == expected {
                verdict = Err("only a device a file system mounts on has a parameter block");
            } else if expected
                && ((*vpb).Type != IO_TYPE_VPB
                    || (*vpb).Size != 0x60
                    || (*vpb).RealDevice != device
                    || !(*vpb).DeviceObject.is_null()
                    || (*vpb).Flags != 0
                    || (*vpb).ReferenceCount != 0)
            {
                verdict = Err("the parameter block is not as Windows makes it");
            }
            IoDeleteDevice(device);
        }
    }
    if verdict.is_ok() && pool::usage_excluding_workers().blocks != before {
        verdict = Err("a deleted device left its parameter block behind");
    }
    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { pool::free(driver.cast()) }.ok();
    verdict
}

/// An MDL for a small buffer has room for seventeen pages, whatever
/// the buffer it was allocated for: Windows takes such an MDL from a
/// list of blocks of one size and marks it `MDL_ALLOCATED_FIXED_SIZE`,
/// and Storport describes a longer buffer with an MDL it allocated for
/// a shorter one (`MmInitializeMdl` again, then
/// `MmBuildMdlForNonPagedPool`). Returns the pages described.
fn mdl_fixed_size() -> Result<usize, &'static str> {
    use crate::io::exports::MmBuildMdlForNonPagedPool;
    use nk_ntabi::io::MDL_ALLOCATED_FIXED_SIZE;
    const PAGE: usize = crate::memory::PAGE_SIZE;
    const PAGES: usize = 17;
    let buffer = pool::alloc_zeroed(PAGES * PAGE, u32::from_le_bytes(*b"Test"));
    if buffer.is_null() {
        return Err("no memory for a buffer");
    }
    // SAFETY: the buffer just made; the MDL is the test's, and is
    // initialised again as the header's `MmInitializeMdl` does it.
    let verdict = unsafe {
        let mdl = IoAllocateMdl(buffer.cast(), 16, 0, 0, core::ptr::null_mut());
        if mdl.is_null() {
            Err("no memory for an MDL")
        } else {
            let verdict = if (*mdl).Size != 0x38 {
                Err("an MDL of one page does not state the size of one page")
            } else if (*mdl).MdlFlags & MDL_ALLOCATED_FIXED_SIZE == 0 {
                Err("a small MDL is not marked as one of the fixed size")
            } else {
                let start = buffer as usize;
                let length = PAGES * PAGE - (start & (PAGE - 1));
                let pages = nk_ntabi::io::span_pages(start, length);
                (*mdl).Next = core::ptr::null_mut();
                (*mdl).Size = (size_of::<MDL>() + pages * 8) as i16;
                (*mdl).MdlFlags = 0;
                (*mdl).StartVa = (start & !(PAGE - 1)) as *mut c_void;
                (*mdl).ByteOffset = (start & (PAGE - 1)) as u32;
                (*mdl).ByteCount = length as u32;
                MmBuildMdlForNonPagedPool(mdl);
                Ok(pages)
            };
            // An MDL too short for what was written to it stops the
            // system here.
            IoFreeMdl(mdl);
            verdict
        }
    };
    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { pool::free(buffer) }.ok();
    verdict
}

/// Two processors create devices for one driver at once: every device
/// ends up on the driver's list. Returns how many.
fn device_list() -> Result<u32, &'static str> {
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let driver = pool::alloc_zeroed(size, u32::from_le_bytes(*b"Test")).cast::<DRIVER_OBJECT>();
    if driver.is_null() {
        return Err("no memory for a driver object");
    }
    let threads = thread::count();
    DRIVER.store(driver, Ordering::Release);
    GO.store(false, Ordering::Release);
    FINISHED.store(0, Ordering::Release);
    FAILED.store(false, Ordering::Release);
    let me = crate::kcore::pcr::current_processor() as usize;
    let started =
        thread::create(create_devices, 0, thread::NORMAL_PRIORITY, 1 << me).and_then(|_| {
            thread::create(
                create_devices,
                0,
                thread::NORMAL_PRIORITY,
                1 << other_processor(),
            )
        });
    GO.store(true, Ordering::Release);
    if started.is_ok() {
        while FINISHED.load(Ordering::Acquire) != 2 {
            thread::yield_now();
        }
    }
    while thread::count() != threads {
        thread::yield_now();
    }
    // Count what the list holds, and take it all down.
    let mut listed = 0;
    // SAFETY: the creators have finished; the list is this test's.
    unsafe {
        loop {
            let device = (*driver).DeviceObject;
            if device.is_null() {
                break;
            }
            listed += 1;
            IoDeleteDevice(device);
        }
    }
    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { pool::free(driver.cast()) }.ok();
    if started.is_err() || FAILED.load(Ordering::Acquire) {
        return Err("devices could not be created");
    }
    if listed != 2 * DEVICES as u32 {
        return Err("devices created at the same time are missing from the driver's list");
    }
    Ok(listed)
}

static EVENT: Slot<KEVENT> = Slot::new();
static WOKEN: AtomicBool = AtomicBool::new(false);
static SET: AtomicBool = AtomicBool::new(false);

fn sleeper(_: usize) {
    // SAFETY: the test's event, initialised before this thread exists.
    unsafe { wait::wait(Some(EVENT.ptr().cast()), None) };
    WOKEN.store(true, Ordering::Release);
}

fn waker(_: usize) {
    while !GO.load(Ordering::Acquire) {
        thread::yield_now();
    }
    // SAFETY: as in `sleeper`.
    unsafe { wait::set_event_raw(EVENT.ptr(), 0) };
    SET.store(true, Ordering::Release);
}

/// A thread of higher priority is made ready for this processor, from
/// another, while this one is at `DISPATCH_LEVEL`. It cannot run yet;
/// it must run the moment the IRQL comes down, not at the next
/// interrupt that happens along.
fn wake_at_dispatch() -> Result<(), &'static str> {
    let threads = thread::count();
    let me = crate::kcore::pcr::current_processor() as usize;
    let other = other_processor();
    GO.store(false, Ordering::Release);
    WOKEN.store(false, Ordering::Release);
    SET.store(false, Ordering::Release);
    // SAFETY: static storage, used by this test's threads only.
    unsafe { wait::init_event_raw(EVENT.ptr(), crate::kcore::EventKind::Synchronization, false) };
    // Above this thread: it runs at once, as far as its wait.
    thread::create(sleeper, 0, thread::NORMAL_PRIORITY + 4, 1 << me).map_err(|_| "no thread")?;
    let alone = other == me;
    if !alone {
        thread::create(waker, 0, thread::NORMAL_PRIORITY, 1 << other).map_err(|_| "no thread")?;
    }
    let early = irql::at(irql::DISPATCH_LEVEL, || {
        if alone {
            // SAFETY: as in `sleeper`.
            unsafe { wait::set_event_raw(EVENT.ptr(), 0) };
        } else {
            GO.store(true, Ordering::Release);
            while !SET.load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
            // Long enough for the other processor's notice to arrive, well
            // short of a clock tick.
            time::stall(300);
        }
        WOKEN.load(Ordering::Acquire)
    });
    let ran = WOKEN.load(Ordering::Acquire);
    while thread::count() != threads {
        thread::yield_now();
    }
    if early {
        return Err("a thread ran on a processor that was at DISPATCH_LEVEL");
    }
    if !ran {
        return Err(
            "a higher-priority thread made ready during DISPATCH_LEVEL did not run when the IRQL came down",
        );
    }
    // Same-CPU deferred wake: waking a higher-priority thread pinned to this
    // CPU while already at `DISPATCH_LEVEL` must flush synchronously when
    // `irql::at` lowers below `DISPATCH_LEVEL`, before returning to the caller.
    if !alone {
        WOKEN.store(false, Ordering::Release);
        // SAFETY: static storage, used by this test's threads only.
        unsafe {
            wait::init_event_raw(EVENT.ptr(), crate::kcore::EventKind::Synchronization, false);
        }
        thread::create(sleeper, 0, thread::NORMAL_PRIORITY + 4, 1 << me)
            .map_err(|_| "no thread")?;
        let self_early = irql::at(irql::DISPATCH_LEVEL, || {
            // SAFETY: as in `sleeper`.
            unsafe { wait::set_event_raw(EVENT.ptr(), 0) };
            WOKEN.load(Ordering::Acquire)
        });
        let self_ran = WOKEN.load(Ordering::Acquire);
        while thread::count() != threads {
            thread::yield_now();
        }
        if self_early {
            return Err("same-CPU deferred wake ran while still at DISPATCH_LEVEL");
        }
        if !self_ran {
            return Err("same-CPU deferred wake did not flush synchronously on IRQL lower");
        }
    }
    // Cross-CPU DISPATCH_LEVEL wake deferral (the hidusb.sys race):
    // when CPU A wakes a thread pinned to CPU B at DISPATCH_LEVEL and then
    // queues a special kernel APC to that thread before lowering IRQL, the
    // woken thread must not leave its wait on CPU B before IRQL drops, and
    // must run the special kernel APC before its wait returns.
    if !alone {
        static CROSS_EV: Slot<nk_ntabi::ke::KEVENT> = Slot::new();
        static CROSS_READY: AtomicBool = AtomicBool::new(false);
        static CROSS_WOKEN: AtomicBool = AtomicBool::new(false);
        static CROSS_APC_RAN: AtomicBool = AtomicBool::new(false);
        static CROSS_SAW_APC: AtomicBool = AtomicBool::new(false);
        static CROSS_THREAD: core::sync::atomic::AtomicPtr<thread::Thread> =
            core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

        /// # Safety
        /// Called by `ke::apc` on `cross_sleeper` at `APC_LEVEL`.
        unsafe extern "C" fn completion_apc(
            _apc: *mut nk_ntabi::ke::KAPC,
            _normal: *mut crate::kcore::seh::DriverFn<nk_ntabi::ke::PKNORMAL_ROUTINE>,
            _ctx: *mut *mut c_void,
            _arg1: *mut *mut c_void,
            _arg2: *mut *mut c_void,
        ) {
            CROSS_APC_RAN.store(true, Ordering::Release);
        }

        fn cross_sleeper(_: usize) {
            CROSS_THREAD.store(
                crate::kcore::exports::KeGetCurrentThread().cast(),
                Ordering::Release,
            );
            CROSS_READY.store(true, Ordering::Release);
            // SAFETY: `CROSS_EV` was initialized before this thread started.
            unsafe { wait::wait(Some(CROSS_EV.ptr().cast()), None) };
            CROSS_SAW_APC.store(CROSS_APC_RAN.load(Ordering::Acquire), Ordering::Release);
            CROSS_WOKEN.store(true, Ordering::Release);
        }

        CROSS_READY.store(false, Ordering::Release);
        CROSS_WOKEN.store(false, Ordering::Release);
        CROSS_APC_RAN.store(false, Ordering::Release);
        CROSS_SAW_APC.store(false, Ordering::Release);
        CROSS_THREAD.store(core::ptr::null_mut(), Ordering::Release);
        // SAFETY: static test event used solely by this test.
        unsafe {
            wait::init_event_raw(
                CROSS_EV.ptr(),
                crate::kcore::EventKind::Synchronization,
                false,
            );
        }
        let cross_threads = thread::count();
        thread::create(cross_sleeper, 0, thread::NORMAL_PRIORITY + 2, 1 << other)
            .map_err(|_| "no thread")?;
        while !CROSS_READY.load(Ordering::Acquire) {
            thread::yield_now();
        }
        // Let `cross_sleeper` enter `wait` on `other`.
        time::stall(500);
        let target = CROSS_THREAD.load(Ordering::Acquire);
        #[expect(
            clippy::disallowed_methods,
            reason = "selftest initializes a local C ABI KAPC struct"
        )]
        // SAFETY: zeroed KAPC initialized below before queueing.
        let mut apc = unsafe { core::mem::zeroed::<nk_ntabi::ke::KAPC>() };
        let (early_cross, apc_queued) = irql::at(irql::DISPATCH_LEVEL, || {
            // SAFETY: `CROSS_EV` is initialized and `cross_sleeper` waits on it.
            unsafe { wait::set_event_raw(CROSS_EV.ptr(), 0) };
            // Wait long enough for `other` to run `cross_sleeper` if `make_ready`
            // published immediately across CPUs.
            time::stall(1000);
            let early = CROSS_WOKEN.load(Ordering::Acquire);
            // Queue the completion special kernel APC while still at
            // DISPATCH_LEVEL, matching `io::irp::finish` after `KeSetEvent`.
            // SAFETY: `apc` lives until `cross_sleeper` settles below; `target` is live.
            unsafe {
                crate::kcore::apc::initialize_apc(
                    &raw mut apc,
                    target,
                    0,
                    Some(completion_apc),
                    None,
                    None,
                    crate::syscall::capture::PreviousMode::Kernel,
                    core::ptr::null_mut(),
                );
            }
            // SAFETY: `apc` was initialized above for live `target`.
            let queued = unsafe {
                crate::kcore::apc::insert_queue_apc(
                    &raw mut apc,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    0,
                )
            };
            (early, queued)
        });
        while thread::count() != cross_threads {
            thread::yield_now();
        }
        if early_cross {
            return Err("cross-CPU thread woke before waking CPU lowered below DISPATCH_LEVEL");
        }
        if !apc_queued || !CROSS_SAW_APC.load(Ordering::Acquire) {
            return Err("woken thread returned from wait before DISPATCH_LEVEL completion APC ran");
        }
        // Also verify WDK-style inline IRQL lowering (`mov cr8, 0` without
        // calling `KeLowerIrql`) flushes deferred cross-CPU wakes via DPC.
        CROSS_READY.store(false, Ordering::Release);
        CROSS_WOKEN.store(false, Ordering::Release);
        let raw_threads = thread::count();
        thread::create(cross_sleeper, 0, thread::NORMAL_PRIORITY + 2, 1 << other)
            .map_err(|_| "no thread")?;
        while !CROSS_READY.load(Ordering::Acquire) {
            thread::yield_now();
        }
        time::stall(500);
        let saved_irql = crate::kcore::exports::KfRaiseIrql(irql::DISPATCH_LEVEL);
        // SAFETY: `CROSS_EV` is initialized and `cross_sleeper` waits on it.
        unsafe { wait::set_event_raw(CROSS_EV.ptr(), 0) };
        time::stall(500);
        let early_raw = CROSS_WOKEN.load(Ordering::Acquire);
        // Lower IRQL directly without `KeLowerIrql` (WDK inline `mov cr8`).
        // SAFETY: restoring saved IRQL after `KfRaiseIrql`.
        unsafe { crate::arch::set_irql(saved_irql) };
        while thread::count() != raw_threads {
            thread::yield_now();
        }
        if early_raw {
            return Err("cross-CPU thread woke before WDK-style inline IRQL lower");
        }
        irp_completion_wake_windows(other)?;
    }
    Ok(())
}

/// Deterministic SMP regression tests for Ring 1 IRP completion wake windows:
/// `< DISPATCH_LEVEL` completion, already-signaled fast-path wait, nonblocking
/// zero-timeout wait, unrelated wait non-blocking, `BeforeSleep` race,
/// `STATUS_MORE_PROCESSING_REQUIRED`, nested/reentrant completion, and SEH
/// exception unwind cleanup inside a completion routine.
fn irp_completion_wake_windows(other: usize) -> Result<(), &'static str> {
    use crate::io::exports::{
        IoAllocateIrp, IoAttachDeviceToDeviceStack, IoBuildDeviceIoControlRequest, IoDetachDevice,
        IoFreeIrp, IofCallDriver, IofCompleteRequest,
    };
    use crate::kcore::seh::DriverFn;
    use nk_ntabi::io::{
        DRIVER_DISPATCH, IO_COMPLETION_ROUTINE, IO_STATUS_BLOCK, IRP, IRP_MJ_DEVICE_CONTROL,
        SL_INVOKE_ON_CANCEL, SL_INVOKE_ON_ERROR, SL_INVOKE_ON_SUCCESS, SL_PENDING_RETURNED,
    };
    use nk_ntabi::status::{
        NTSTATUS, STATUS_MORE_PROCESSING_REQUIRED, STATUS_PENDING, STATUS_SUCCESS,
    };

    const FILE_DEVICE_UNKNOWN: u32 = 0x0000_0022;
    const IOCTL_WAKE: u32 = 0x0022_2000;
    const EXPECTED_INFO: usize = 0x1234;

    struct IrpWakeCtx {
        irp_ready: KEVENT,
        unrelated_ev: KEVENT,
        done_ev: KEVENT,
        user_ev: KEVENT,
        user_iosb: IO_STATUS_BLOCK,
        pending_irp: AtomicPtr<IRP>,
        nested_irp: AtomicPtr<IRP>,
        // Mode flags:
        waiter_polls_already_signaled: AtomicBool,
        return_mpr: AtomicBool,
        raise_seh: AtomicBool,
        do_nested: AtomicBool,
        use_stack_objects: AtomicBool,
        stall_us: AtomicU64,
        // Live observations:
        comp_irql: AtomicU32,
        nested_irql: AtomicU32,
        nested_ran: AtomicBool,
        comp_signaled: AtomicBool,
        comp_leaving: AtomicBool,
        waiter_returned: AtomicBool,
        woke_during_comp: AtomicBool,
        unrelated_during_comp: AtomicBool,
        zero_wait_status: AtomicU32,
        zero_during_comp: AtomicBool,
        imm_status: AtomicU32,
        imm_info: AtomicU64,
        stack_iosb_ok: AtomicBool,
    }

    static LOWER_DEV: AtomicPtr<DEVICE_OBJECT> = AtomicPtr::new(core::ptr::null_mut());
    static UPPER_DEV: AtomicPtr<DEVICE_OBJECT> = AtomicPtr::new(core::ptr::null_mut());
    static ACTIVE_CTX: AtomicPtr<IrpWakeCtx> = AtomicPtr::new(core::ptr::null_mut());

    /// # Safety
    /// Called by `IofCompleteRequest` for the nested test IRP.
    unsafe extern "C" fn nested_completion(
        _dev: *mut DEVICE_OBJECT,
        _irp: *mut IRP,
        context: *mut c_void,
    ) -> NTSTATUS {
        // SAFETY: `context` points to the live `IrpWakeCtx` for this sub-case.
        let ctx = unsafe { &*context.cast::<IrpWakeCtx>() };
        ctx.nested_irql
            .store(u32::from(irql::current()), Ordering::Release);
        ctx.nested_ran.store(true, Ordering::Release);
        STATUS_MORE_PROCESSING_REQUIRED
    }

    /// # Safety
    /// Called by `IofCompleteRequest` for the outer test IRP.
    unsafe extern "C" fn upper_completion(
        _dev: *mut DEVICE_OBJECT,
        irp: *mut IRP,
        context: *mut c_void,
    ) -> NTSTATUS {
        // SAFETY: `context` points to the live `IrpWakeCtx` for this sub-case.
        let ctx = unsafe { &*context.cast::<IrpWakeCtx>() };
        ctx.comp_irql
            .store(u32::from(irql::current()), Ordering::Release);
        // SAFETY: `irp` is the live completing IRP.
        if unsafe { (*irp).PendingReturned } != 0 && !ctx.return_mpr.load(Ordering::Acquire) {
            // SAFETY: `irp` has a valid current stack location during completion unwind.
            unsafe { (*(*irp).CurrentStackLocation).Control |= SL_PENDING_RETURNED };
        }
        if ctx.do_nested.load(Ordering::Acquire) {
            let n = ctx.nested_irp.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !n.is_null() {
                // SAFETY: `n` is our allocated nested test IRP.
                unsafe {
                    (*n).IoStatus.Status = STATUS_SUCCESS;
                    (*n).IoStatus.Information = 0x7777;
                    IofCompleteRequest(n, 0);
                }
            }
        }
        // Signal `irp->UserEvent` (simulating `hidusb.sys` signaling its own
        // stack-resident event inside a completion routine before returning
        // `STATUS_CONTINUE_COMPLETION`).
        // SAFETY: `irp->UserEvent` is a live `KEVENT` owned by the requester.
        let uev = unsafe { (*irp).UserEvent };
        if !uev.is_null() {
            // SAFETY: `uev` is a live initialized `KEVENT`.
            unsafe { wait::set_event_raw(uev, 0) };
        }
        ctx.comp_signaled.store(true, Ordering::Release);
        let stall = ctx.stall_us.load(Ordering::Acquire);
        if stall > 0 {
            time::stall(stall);
        }
        ctx.woke_during_comp.store(
            ctx.waiter_returned.load(Ordering::Acquire),
            Ordering::Release,
        );
        ctx.comp_leaving.store(true, Ordering::Release);
        if ctx.raise_seh.load(Ordering::Acquire) {
            // SAFETY: raising an SEH status caught by the test's `nk_seh_try` wrapper.
            unsafe {
                crate::arch::seh::nk_entry_ExRaiseStatus(STATUS_ACCESS_VIOLATION.cast_signed())
            };
        }
        if ctx.return_mpr.load(Ordering::Acquire) {
            STATUS_MORE_PROCESSING_REQUIRED
        } else {
            STATUS_SUCCESS
        }
    }

    /// # Safety
    /// Dispatch routine for the 2-layer test driver.
    unsafe extern "C" fn test_dispatch(dev: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
        let ctx_ptr = ACTIVE_CTX.load(Ordering::Acquire);
        if dev == LOWER_DEV.load(Ordering::Acquire) {
            // SAFETY: `irp` is a live dispatched IRP.
            unsafe { (*(*irp).CurrentStackLocation).Control |= SL_PENDING_RETURNED };
            if !ctx_ptr.is_null() {
                // SAFETY: `ctx_ptr` points to the live `IrpWakeCtx`.
                let ctx = unsafe { &*ctx_ptr };
                ctx.pending_irp.store(irp, Ordering::Release);
                // SAFETY: `irp_ready` is initialized.
                unsafe { wait::set_event_raw((&raw const ctx.irp_ready).cast_mut(), 0) };
            }
            return STATUS_PENDING;
        }
        // Upper layer: copy stack location, set completion routine, forward to lower.
        // SAFETY: `irp` has at least two stack locations (`Upper` -> `Lower`).
        unsafe {
            let cur = (*irp).CurrentStackLocation;
            let next = cur.sub(1);
            (*next).MajorFunction = (*cur).MajorFunction;
            (*next).MinorFunction = (*cur).MinorFunction;
            (*next).Flags = (*cur).Flags;
            (*next).Parameters = (*cur).Parameters;
            (*next).FileObject = (*cur).FileObject;
            (*next).CompletionRoutine = DriverFn::some(upper_completion as IO_COMPLETION_ROUTINE);
            (*next).Context = ctx_ptr.cast();
            (*next).Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
            IofCallDriver(LOWER_DEV.load(Ordering::Acquire), irp)
        }
    }

    extern "C" fn complete_under_seh(ctx_raw: usize) {
        let irp = ctx_raw as *mut IRP;
        // SAFETY: `irp` is our live pended test IRP.
        unsafe { IofCompleteRequest(irp, 0) };
    }

    fn requester_entry(arg: usize) {
        // SAFETY: `arg` is a live `*mut IrpWakeCtx` valid until this thread exits.
        let ctx = unsafe { &*(arg as *mut IrpWakeCtx) };
        let upper = UPPER_DEV.load(Ordering::Acquire);
        let use_stack = ctx.use_stack_objects.load(Ordering::Acquire);

        let mut stack_ev = core::mem::MaybeUninit::<KEVENT>::zeroed();
        let mut stack_iosb = IO_STATUS_BLOCK {
            Status: STATUS_PENDING,
            Information: 0xDEAD,
        };
        let (ev_ptr, iosb_ptr) = if use_stack {
            // SAFETY: initializing stack-resident `KEVENT` used only within this frame.
            unsafe {
                wait::init_event_raw(
                    stack_ev.as_mut_ptr(),
                    crate::kcore::EventKind::Synchronization,
                    false,
                );
            }
            (stack_ev.as_mut_ptr(), &raw mut stack_iosb)
        } else {
            (
                (&raw const ctx.user_ev).cast_mut(),
                (&raw const ctx.user_iosb).cast_mut(),
            )
        };
        // SAFETY: `iosb_ptr` is uniquely owned by this requester until completion.
        unsafe {
            (*iosb_ptr).Status = STATUS_PENDING;
            (*iosb_ptr).Information = 0xDEAD;
        }
        // SAFETY: `upper`, `ev_ptr`, and `iosb_ptr` are live for this request.
        let irp = unsafe {
            IoBuildDeviceIoControlRequest(
                IOCTL_WAKE,
                upper,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
                0,
                ev_ptr,
                iosb_ptr,
            )
        };
        if irp.is_null() {
            return;
        }
        // SAFETY: `irp` was just built for `upper`.
        let _ = unsafe { IofCallDriver(upper, irp) };

        if ctx.waiter_polls_already_signaled.load(Ordering::Acquire) {
            while !ctx.comp_signaled.load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
            // 1. Unrelated wait must NOT be blocked by the in-flight IRP completion.
            // SAFETY: `unrelated_ev` is live and signaled.
            unsafe { wait::wait(Some((&raw const ctx.unrelated_ev).cast_mut().cast()), None) };
            ctx.unrelated_during_comp
                .store(!ctx.comp_leaving.load(Ordering::Acquire), Ordering::Release);

            // 2. Nonblocking zero-timeout wait on `ev_ptr` must return immediately.
            // SAFETY: `ev_ptr` is live and already signaled.
            let z_st = unsafe { wait::wait(Some(ev_ptr.cast()), Some(0)) };
            ctx.zero_wait_status.store(z_st, Ordering::Release);
            ctx.zero_during_comp
                .store(!ctx.comp_leaving.load(Ordering::Acquire), Ordering::Release);

            // 3. Blocking wait on already-signaled `ev_ptr` MUST serialize until
            //    `IopCompleteRequest` has executed and updated `iosb_ptr`.
            // SAFETY: `ev_ptr` is live.
            unsafe { wait::wait(Some(ev_ptr.cast()), None) };
        } else {
            // SAFETY: `ev_ptr` is live.
            unsafe { wait::wait(Some(ev_ptr.cast()), None) };
        }
        ctx.waiter_returned.store(true, Ordering::Release);
        // Immediately snapshot `iosb_ptr` BEFORE returning / popping stack!
        // SAFETY: `iosb_ptr` is live in this frame.
        let (st, info) = unsafe { ((*iosb_ptr).Status, (*iosb_ptr).Information) };
        ctx.imm_status.store(st.cast_unsigned(), Ordering::Release);
        ctx.imm_info.store(info as u64, Ordering::Release);
        if use_stack {
            ctx.stack_iosb_ok.store(
                st == STATUS_SUCCESS && info == EXPECTED_INFO,
                Ordering::Release,
            );
            // Poison stack event header immediately after return to expose any
            // late `IopCompleteRequest` touching a reused stack frame.
            // SAFETY: `stack_ev` is exclusively owned by this stack frame now.
            unsafe {
                core::ptr::write_bytes(
                    stack_ev.as_mut_ptr().cast::<u8>(),
                    0xCC,
                    size_of::<KEVENT>(),
                );
            }
        }
        if ctx.return_mpr.load(Ordering::Acquire) {
            // Finish freeing the MPR IRP cleanly.
            // SAFETY: `upper_completion` returned `STATUS_MORE_PROCESSING_REQUIRED`,
            // transferring ownership of `irp` back to this requester.
            unsafe { IofCompleteRequest(irp, 0) };
            // SAFETY: `ev_ptr` is live (heap `ctx.user_ev` for MPR case).
            unsafe { wait::wait(Some(ev_ptr.cast()), None) };
        }
        // SAFETY: `done_ev` is live.
        unsafe { wait::wait(Some((&raw const ctx.done_ev).cast_mut().cast()), None) };
    }

    // Build a minimal 2-device driver stack for the duration of this test.
    // SAFETY: `DRIVER_OBJECT` is a plain C ABI struct valid when zero-initialized.
    let mut driver = unsafe { core::mem::zeroed::<DRIVER_OBJECT>() };
    driver.MajorFunction[IRP_MJ_DEVICE_CONTROL as usize] =
        DriverFn::some(test_dispatch as DRIVER_DISPATCH);
    let mut lower: *mut DEVICE_OBJECT = core::ptr::null_mut();
    let mut upper: *mut DEVICE_OBJECT = core::ptr::null_mut();
    // SAFETY: `driver` lives on this stack until both devices are deleted below.
    let st1 = unsafe {
        IoCreateDevice(
            &raw mut driver,
            0,
            core::ptr::null(),
            FILE_DEVICE_UNKNOWN,
            0,
            0,
            &raw mut lower,
        )
    };
    if st1 != STATUS_SUCCESS || lower.is_null() {
        return Err("irp-wake: failed to create lower device");
    }
    // SAFETY: `driver` lives on this stack until both devices are deleted below.
    let st2 = unsafe {
        IoCreateDevice(
            &raw mut driver,
            0,
            core::ptr::null(),
            FILE_DEVICE_UNKNOWN,
            0,
            0,
            &raw mut upper,
        )
    };
    if st2 != STATUS_SUCCESS || upper.is_null() {
        // SAFETY: `lower` was created above.
        unsafe { IoDeleteDevice(lower) };
        return Err("irp-wake: failed to create upper device");
    }
    // SAFETY: `upper` and `lower` are live test devices.
    unsafe {
        (*lower).Flags.fetch_and(!0x80, Ordering::AcqRel);
        (*upper).Flags.fetch_and(!0x80, Ordering::AcqRel);
        IoAttachDeviceToDeviceStack(upper, lower);
    }
    LOWER_DEV.store(lower, Ordering::Release);
    UPPER_DEV.store(upper, Ordering::Release);

    let run_one = |complete_at_dpc: bool,
                   polls_already: bool,
                   return_mpr: bool,
                   raise_seh: bool,
                   do_nested: bool,
                   use_stack: bool,
                   stall_us: u64,
                   notif_event: bool|
     -> Result<IrpWakeCtx, &'static str> {
        let mut ctx = IrpWakeCtx {
            // SAFETY: `KEVENT` is initialized via `init_event_raw` immediately below.
            irp_ready: unsafe { core::mem::zeroed() },
            // SAFETY: `KEVENT` is initialized via `init_event_raw` immediately below.
            unrelated_ev: unsafe { core::mem::zeroed() },
            // SAFETY: `KEVENT` is initialized via `init_event_raw` immediately below.
            done_ev: unsafe { core::mem::zeroed() },
            // SAFETY: `KEVENT` is initialized via `init_event_raw` immediately below.
            user_ev: unsafe { core::mem::zeroed() },
            user_iosb: IO_STATUS_BLOCK {
                Status: STATUS_PENDING,
                Information: 0,
            },
            pending_irp: AtomicPtr::new(core::ptr::null_mut()),
            nested_irp: AtomicPtr::new(core::ptr::null_mut()),
            waiter_polls_already_signaled: AtomicBool::new(polls_already),
            return_mpr: AtomicBool::new(return_mpr),
            raise_seh: AtomicBool::new(raise_seh),
            do_nested: AtomicBool::new(do_nested),
            use_stack_objects: AtomicBool::new(use_stack),
            stall_us: AtomicU64::new(stall_us),
            comp_irql: AtomicU32::new(u32::MAX),
            nested_irql: AtomicU32::new(u32::MAX),
            nested_ran: AtomicBool::new(false),
            comp_signaled: AtomicBool::new(false),
            comp_leaving: AtomicBool::new(false),
            waiter_returned: AtomicBool::new(false),
            woke_during_comp: AtomicBool::new(false),
            unrelated_during_comp: AtomicBool::new(false),
            zero_wait_status: AtomicU32::new(u32::MAX),
            zero_during_comp: AtomicBool::new(false),
            imm_status: AtomicU32::new(STATUS_PENDING.cast_unsigned()),
            imm_info: AtomicU64::new(0),
            stack_iosb_ok: AtomicBool::new(false),
        };
        let ev_kind = if notif_event {
            crate::kcore::EventKind::Notification
        } else {
            crate::kcore::EventKind::Synchronization
        };
        // SAFETY: initializing local `KEVENT` fields inside `ctx`.
        unsafe {
            wait::init_event_raw(
                &raw mut ctx.irp_ready,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut ctx.unrelated_ev,
                crate::kcore::EventKind::Notification,
                true,
            );
            wait::init_event_raw(
                &raw mut ctx.done_ev,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(&raw mut ctx.user_ev, ev_kind, false);
        }
        let nested = if do_nested {
            let n = IoAllocateIrp(2, 0);
            if n.is_null() {
                return Err("irp-wake: IoAllocateIrp failed");
            }
            // SAFETY: `n` has 2 stack locations.
            unsafe {
                (*n).CurrentLocation -= 1;
                (*n).CurrentStackLocation = (*n).CurrentStackLocation.sub(1);
                let next = (*n).CurrentStackLocation.sub(1);
                (*next).CompletionRoutine =
                    DriverFn::some(nested_completion as IO_COMPLETION_ROUTINE);
                (*next).Context = (&raw mut ctx).cast();
                (*next).Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
                (*n).CurrentLocation -= 1;
                (*n).CurrentStackLocation = (*n).CurrentStackLocation.sub(1);
            }
            ctx.nested_irp.store(n, Ordering::Release);
            n
        } else {
            core::ptr::null_mut()
        };

        ACTIVE_CTX.store(&raw mut ctx, Ordering::Release);
        let before_threads = thread::count();
        let started = thread::create(
            requester_entry,
            (&raw mut ctx).addr(),
            thread::NORMAL_PRIORITY + 2,
            1 << other,
        );
        if started.is_err() {
            ACTIVE_CTX.store(core::ptr::null_mut(), Ordering::Release);
            if !nested.is_null() {
                // SAFETY: `nested` was allocated above.
                unsafe { IoFreeIrp(nested) };
            }
            return Err("irp-wake: failed to spawn requester thread");
        }
        // SAFETY: `ctx.irp_ready` is live and signaled by `test_dispatch`.
        unsafe { wait::wait(Some((&raw mut ctx.irp_ready).cast()), None) };
        if !polls_already && stall_us > 0 {
            // Let requester settle into sleep on CPU `other`.
            time::stall(500);
        }
        let irp = ctx.pending_irp.load(Ordering::Acquire);
        // SAFETY: `irp` is the pended test IRP.
        unsafe {
            (*irp).IoStatus.Status = STATUS_SUCCESS;
            (*irp).IoStatus.Information = EXPECTED_INFO;
        }
        let run_complete = || -> Result<(), &'static str> {
            if raise_seh {
                super::except::raises(complete_under_seh, irp.addr(), STATUS_ACCESS_VIOLATION)?;
                // After the SEH unwind out of `upper_completion`, the IRP is
                // still alive and owned by the test: its upper completion
                // routine was already cleared before invocation, so calling
                // `IofCompleteRequest` again finishes and frees it cleanly.
                // SAFETY: `irp` was unwound out of `upper_completion` and not freed.
                unsafe { IofCompleteRequest(irp, 0) };
            } else {
                // SAFETY: `irp` is our live pended test IRP.
                unsafe { IofCompleteRequest(irp, 0) };
            }
            Ok(())
        };
        let comp_res = if complete_at_dpc {
            crate::kcore::seh::drop_on_unwind(irql::raise_to(irql::DISPATCH_LEVEL), |_| {
                run_complete()
            })
        } else {
            run_complete()
        };
        // SAFETY: `ctx.done_ev` is live.
        unsafe { wait::set_event_raw(&raw mut ctx.done_ev, 0) };
        while thread::count() != before_threads {
            thread::yield_now();
        }
        ACTIVE_CTX.store(core::ptr::null_mut(), Ordering::Release);
        if !nested.is_null() {
            // SAFETY: `nested` returned `STATUS_MORE_PROCESSING_REQUIRED` and belongs to us.
            unsafe { IoFreeIrp(nested) };
        }
        comp_res?;
        Ok(ctx)
    };

    let result = (|| -> Result<(), &'static str> {
        // 1. `< DISPATCH_LEVEL` (PASSIVE_LEVEL) completion with asleep waiter.
        let c1 = run_one(false, false, false, false, false, false, 1500, false)?;
        if c1.comp_irql.load(Ordering::Acquire) != u32::from(irql::PASSIVE_LEVEL) {
            return Err("irp-wake: PASSIVE_LEVEL completion altered caller IRQL");
        }
        if c1.woke_during_comp.load(Ordering::Acquire) {
            return Err("irp-wake: PASSIVE_LEVEL waiter returned before completion finished");
        }
        if c1.imm_status.load(Ordering::Acquire) != STATUS_SUCCESS.cast_unsigned()
            || c1.imm_info.load(Ordering::Acquire) != EXPECTED_INFO as u64
        {
            return Err("irp-wake: PASSIVE_LEVEL waiter returned before IopCompleteRequest ran");
        }

        // 2. Already-signaled fast-path (NotificationEvent) at PASSIVE_LEVEL:
        //    unrelated wait and zero-timeout wait must NOT block; blocking wait
        //    MUST serialize until IopCompleteRequest finishes updating IOSB.
        let c2 = run_one(false, true, false, false, false, false, 1500, true)?;
        if !c2.unrelated_during_comp.load(Ordering::Acquire) {
            return Err("irp-wake: unrelated wait was blocked by in-flight IRP completion");
        }
        if c2.zero_wait_status.load(Ordering::Acquire) != STATUS_SUCCESS.cast_unsigned()
            || !c2.zero_during_comp.load(Ordering::Acquire)
        {
            return Err("irp-wake: zero-timeout wait blocked or failed during IRP completion");
        }
        if c2.woke_during_comp.load(Ordering::Acquire)
            || c2.imm_info.load(Ordering::Acquire) != EXPECTED_INFO as u64
        {
            return Err("irp-wake: already-signaled blocking wait outran IopCompleteRequest");
        }

        // 3. Already-signaled fast-path at DISPATCH_LEVEL.
        let c3 = run_one(true, true, false, false, false, false, 1500, true)?;
        if c3.comp_irql.load(Ordering::Acquire) != u32::from(irql::DISPATCH_LEVEL) {
            return Err("irp-wake: DISPATCH_LEVEL completion altered caller IRQL");
        }
        if !c3.unrelated_during_comp.load(Ordering::Acquire)
            || !c3.zero_during_comp.load(Ordering::Acquire)
        {
            return Err("irp-wake: DISPATCH_LEVEL unrelated or zero-timeout wait blocked");
        }
        if c3.woke_during_comp.load(Ordering::Acquire)
            || c3.imm_info.load(Ordering::Acquire) != EXPECTED_INFO as u64
        {
            return Err("irp-wake: DISPATCH_LEVEL already-signaled wait outran IopCompleteRequest");
        }

        // 4. `STATUS_MORE_PROCESSING_REQUIRED`: waiter must wake without deadlock
        //    and Stage 2 must not have written `UserIosb` before re-completion.
        let c4 = run_one(false, false, true, false, false, false, 200, false)?;
        if c4.imm_status.load(Ordering::Acquire) != STATUS_PENDING.cast_unsigned() {
            return Err("irp-wake: MPR unexpectedly ran Stage 2 completion");
        }

        // 5. Nested completion at PASSIVE_LEVEL and DISPATCH_LEVEL without deadlock.
        let c5 = run_one(false, false, false, false, true, false, 500, false)?;
        if !c5.nested_ran.load(Ordering::Acquire)
            || c5.nested_irql.load(Ordering::Acquire) != u32::from(irql::PASSIVE_LEVEL)
            || c5.imm_info.load(Ordering::Acquire) != EXPECTED_INFO as u64
        {
            return Err("irp-wake: PASSIVE_LEVEL nested completion failed");
        }
        let c6 = run_one(true, false, false, false, true, false, 500, false)?;
        if !c6.nested_ran.load(Ordering::Acquire)
            || c6.nested_irql.load(Ordering::Acquire) != u32::from(irql::DISPATCH_LEVEL)
            || c6.imm_info.load(Ordering::Acquire) != EXPECTED_INFO as u64
        {
            return Err("irp-wake: DISPATCH_LEVEL nested completion failed");
        }

        // 6. SEH unwind out of a completion routine must release the guard so
        //    the waiter does not deadlock.
        let _c7 = run_one(false, false, false, true, false, false, 200, false)?;

        // 7. Tight `BeforeSleep` + stack-resident `KEVENT`/`IO_STATUS_BLOCK` stress
        //    (32 iterations alternating PASSIVE_LEVEL and DISPATCH_LEVEL).
        for iter in 0..32u32 {
            let cs = run_one(iter & 1 == 1, false, false, false, false, true, 0, false)?;
            if !cs.stack_iosb_ok.load(Ordering::Acquire) {
                return Err("irp-wake: stack-resident IOSB not updated before wait returned");
            }
        }
        Ok(())
    })();

    LOWER_DEV.store(core::ptr::null_mut(), Ordering::Release);
    UPPER_DEV.store(core::ptr::null_mut(), Ordering::Release);
    // SAFETY: tearing down the two devices created above after all worker threads exited.
    unsafe {
        IoDetachDevice(lower);
        IoDeleteDevice(upper);
        IoDeleteDevice(lower);
    }
    result
}

static NAMED: AtomicU32 = AtomicU32::new(0);
const NAME: &str = "\\Device\\NkOpenDelete";

fn create_and_delete(_: usize) {
    let name: alloc::vec::Vec<u16> = NAME.encode_utf16().collect();
    let name = nk_ntabi::io::UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: name.as_ptr().cast_mut(),
    };
    for _ in 0..2000 {
        let mut device: *mut DEVICE_OBJECT = core::ptr::null_mut();
        // SAFETY: the test's driver object, alive until this thread has
        // finished; the device is deleted by the thread that made it.
        unsafe {
            if IoCreateDevice(
                DRIVER.load(Ordering::Acquire),
                0,
                &raw const name,
                0x22,
                0,
                0,
                &raw mut device,
            ) == 0
            {
                NAMED.fetch_add(1, Ordering::AcqRel);
                IoDeleteDevice(device);
            }
        }
    }
    FINISHED.fetch_add(1, Ordering::AcqRel);
}

/// A device is opened by name on one processor while another keeps
/// creating and deleting it. The device is never finished being set up,
/// so no open may succeed; and none may touch a device that has gone.
/// Returns how many opens were tried.
fn open_delete() -> Result<u32, &'static str> {
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let driver = pool::alloc_zeroed(size, u32::from_le_bytes(*b"Test")).cast::<DRIVER_OBJECT>();
    if driver.is_null() {
        return Err("no memory for a driver object");
    }
    let threads = thread::count();
    DRIVER.store(driver, Ordering::Release);
    FINISHED.store(0, Ordering::Release);
    NAMED.store(0, Ordering::Release);
    let (mut tried, mut opened) = (0, false);
    if thread::create(
        create_and_delete,
        0,
        thread::NORMAL_PRIORITY,
        1 << other_processor(),
    )
    .is_ok()
    {
        while FINISHED.load(Ordering::Acquire) != 1 {
            match super::open(NAME) {
                Ok(file) => {
                    opened = true;
                    crate::io::file::close(file);
                }
                Err(_) => tried += 1,
            }
            thread::yield_now();
        }
    }
    while thread::count() != threads {
        thread::yield_now();
    }
    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { pool::free(driver.cast()) }.ok();
    if opened {
        return Err("a device that was never finished being set up was opened");
    }
    if NAMED.load(Ordering::Acquire) != 2000 {
        return Err("the device could not be created and deleted");
    }
    Ok(tried)
}

static RAN: AtomicU32 = AtomicU32::new(0);
static GOT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static ITEM: Slot<nk_ntabi::ex::WORK_QUEUE_ITEM> = Slot::new();

/// Wait, a second at most, for `RAN` to reach `count`.
fn ran(count: u32) -> bool {
    for _ in 0..1000 {
        if RAN.load(Ordering::Acquire) == count {
            return true;
        }
        time::stall(1_000);
    }
    false
}

/// A work routine that counts its runs.
///
/// # Safety
/// Called as a work routine.
unsafe extern "C" fn count_run(_: *mut c_void) {
    RAN.fetch_add(1, Ordering::AcqRel);
}

/// Windows 10 has seven kinds of work queue; an item sent to any of
/// them runs.
fn queue_types() -> Result<(), &'static str> {
    RAN.store(0, Ordering::Release);
    for queue_type in 0..7u32 {
        // SAFETY: static storage for an item that is on no queue: the
        // one before has run.
        unsafe {
            let item = ITEM.ptr();
            (&raw mut (*item).WorkerRoutine).write(crate::kcore::seh::DriverFn::some(count_run));
            (&raw mut (*item).Parameter).write(core::ptr::null_mut());
            (&raw mut (*item).List.Flink).write(core::ptr::null_mut());
            crate::executive::exports::ExQueueWorkItem(item, queue_type);
        }
        if !ran(queue_type + 1) {
            return Err("a work item sent to one of Windows' queue types did not run");
        }
    }
    Ok(())
}

/// The routine of the driver-object work item.
///
/// # Safety
/// Called as an I/O work routine.
unsafe extern "C" fn io_routine(object: *mut DEVICE_OBJECT, _: *mut c_void) {
    GOT.store(object.cast(), Ordering::Release);
    RAN.fetch_add(1, Ordering::AcqRel);
}

/// An I/O work item may be allocated against a driver object instead
/// of a device; its routine is handed that object.
fn driver_object() -> Result<(), &'static str> {
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let driver = pool::alloc_zeroed(size, u32::from_le_bytes(*b"Test")).cast::<DRIVER_OBJECT>();
    if driver.is_null() {
        return Err("no memory for a driver object");
    }
    RAN.store(0, Ordering::Release);
    // SAFETY: the test's own driver object, marked as one, which
    // outlives the item's run.
    let result = unsafe {
        (*driver).Type = nk_ntabi::io::IO_TYPE_DRIVER;
        let item = crate::executive::exports::IoAllocateWorkItem(driver.cast());
        if item.is_null() {
            Err("no memory for a work item")
        } else {
            crate::executive::exports::IoQueueWorkItem(
                item,
                Some(io_routine),
                1,
                core::ptr::null_mut(),
            );
            let result = if !ran(1) {
                Err("a work item of a driver object did not run")
            } else if GOT.load(Ordering::Acquire) != driver.cast() {
                Err("the routine was not handed the driver object")
            } else {
                Ok(())
            };
            // The worker is out of the routine a moment after it counts.
            time::stall(2_000);
            crate::executive::exports::IoFreeWorkItem(item);
            result
        }
    };
    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { pool::free(driver.cast()) }.ok();
    result
}

/// What a system thread's routine found: that it ran, and the handle
/// its creator was to be given.
static STARTED: AtomicU32 = AtomicU32::new(0);
static HANDLE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static HANDLE_SEEN: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

/// # Safety
/// Called as a system thread's start routine.
unsafe extern "C" fn note_start(_: *mut c_void) {
    HANDLE_SEEN.store(HANDLE.load(Ordering::Acquire), Ordering::Release);
    STARTED.fetch_add(1, Ordering::AcqRel);
}

/// `PsCreateSystemThread` reports failure only for a thread that never
/// runs: one that cannot be given its handle is not started, and
/// leaves nothing behind. One that can finds the handle already handed
/// to its creator when it starts, as on Windows, which readies the
/// thread last.
fn thread_without_handle() -> Result<(), &'static str> {
    const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009Au32 as i32;
    let threads = thread::count();
    STARTED.store(0, Ordering::Release);
    // SAFETY: the routine takes any context.
    let status = unsafe {
        crate::process::create_system_thread(note_start, core::ptr::null_mut(), |_| {
            STATUS_INSUFFICIENT_RESOURCES
        })
    };
    if status != STATUS_INSUFFICIENT_RESOURCES {
        return Err("a thread that got no handle was not reported as the failure it was");
    }
    // Long enough for a thread that was started to run.
    for _ in 0..100 {
        time::stall(1_000);
        thread::yield_now();
    }
    if STARTED.load(Ordering::Acquire) != 0 {
        return Err("PsCreateSystemThread failed, and the thread ran all the same");
    }
    if thread::count() != threads {
        return Err("a thread that was never started is still there");
    }

    HANDLE.store(core::ptr::null_mut(), Ordering::Release);
    HANDLE_SEEN.store(core::ptr::null_mut(), Ordering::Release);
    // SAFETY: `HANDLE` is room for a handle; the routine takes any
    // context.
    let status = unsafe {
        crate::process::exports::PsCreateSystemThread(
            HANDLE.as_ptr(),
            0x001F_FFFF,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            Some(note_start),
            core::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err("a system thread could not be created");
    }
    let handle = HANDLE.load(Ordering::Acquire);
    // The thread runs and ends, however long that takes.
    while STARTED.load(Ordering::Acquire) != 1 || thread::count() != threads {
        thread::yield_now();
    }
    if crate::syscall::zw::ZwClose(nk_ntabi::ob::Handle::from_raw(handle)) != 0 {
        return Err("the new thread's handle did not close");
    }
    if handle.is_null() || HANDLE_SEEN.load(Ordering::Acquire) != handle {
        return Err("a system thread ran before its creator had been given its handle");
    }
    Ok(())
}

/// The handle the opener keeps getting, for the closer to close, and
/// how often the closer got there first.
static GUESSED: AtomicU64 = AtomicU64::new(0);
static STOLEN: AtomicU32 = AtomicU32::new(0);

fn close_guessed(_: usize) {
    while !GO.load(Ordering::Acquire) {
        thread::yield_now();
    }
    while GO.load(Ordering::Acquire) {
        if handle::close(GUESSED.load(Ordering::Relaxed)) == 0 {
            STOLEN.fetch_add(1, Ordering::AcqRel);
        }
    }
    FINISHED.fetch_add(1, Ordering::AcqRel);
}

/// Handle numbers are predictable: the lowest free slot is used first.
/// So a handle can be closed, from another processor, the instant it
/// is in the table, before its opener has returned. It owns its
/// reference and its place in the object's handle count by then: the
/// close gives up what the handle had, never what it was about to get.
/// The object here has one reference besides the handle's, so a close
/// that came too early would free it under its opener. Returns the
/// handles opened and how many of them the other processor closed.
fn open_close_race() -> Result<(u32, u32), &'static str> {
    let threads = thread::count();
    let (pool_before, handles_before) = (pool::usage_excluding_workers().blocks, handle::count());
    GO.store(false, Ordering::Release);
    FINISHED.store(0, Ordering::Release);
    STOLEN.store(0, Ordering::Release);
    GUESSED.store(0, Ordering::Release);
    thread::create(
        close_guessed,
        0,
        thread::NORMAL_PRIORITY,
        1 << other_processor(),
    )?;
    let mut opened = 0;
    let mut wrong = None;
    let deadline = time::interrupt_time() + RACE_TIME;
    while time::interrupt_time() < deadline && wrong.is_none() {
        // A few hundred opens between looks at the clock.
        for _ in 0..256 {
            let Some(body) = crate::object::object::create(
                &crate::object::object::EVENT_TYPE,
                size_of::<KEVENT>(),
            ) else {
                wrong = Some("no memory for an object");
                break;
            };
            // SAFETY: a fresh object this test holds the reference to,
            // which it gives up last.
            unsafe {
                let stolen = STOLEN.load(Ordering::Acquire);
                let Ok(opened_as) = handle::open(body, 0) else {
                    crate::object::object::dereference(body);
                    wrong = Some("no memory for a handle");
                    break;
                };
                opened += 1;
                GUESSED.store(opened_as, Ordering::Relaxed);
                GO.store(true, Ordering::Release);
                if handle::close(opened_as) != 0 {
                    // The closer has it: wait until it is done with it.
                    while STOLEN.load(Ordering::Acquire) == stolen {
                        core::hint::spin_loop();
                    }
                }
                if crate::object::object::handle_count(body).load(Ordering::Acquire) != 0 {
                    wrong = Some("an object's handle count is not zero with its handle closed");
                }
                if crate::object::object::dereference(body) != 0 {
                    wrong = Some("an object outlived its handle and its creator's reference");
                }
            }
        }
    }
    GO.store(true, Ordering::Release);
    GO.store(false, Ordering::Release);
    while FINISHED.load(Ordering::Acquire) != 1 || thread::count() != threads {
        thread::yield_now();
    }
    if let Some(wrong) = wrong {
        return Err(wrong);
    }
    if handle::count() != handles_before || pool::usage_excluding_workers().blocks != pool_before {
        return Err("handles closed from two processors left a handle or an object behind");
    }
    Ok((opened, STOLEN.load(Ordering::Acquire)))
}

/// How long the race is run: 300 ms.
const RACE_TIME: u64 = 3_000_000;

/// The MDL [`probe_for`] probes.
static PROBED: AtomicPtr<MDL> = AtomicPtr::new(core::ptr::null_mut());

/// `MmProbeAndLockPages(Mdl, KernelMode, operation)`, as a driver calls
/// it.
extern "C" fn probe_for(operation: usize) {
    // SAFETY: the test's MDL, whose pages are not locked.
    unsafe {
        crate::arch::seh::nk_entry_MmProbeAndLockPages(
            PROBED.load(Ordering::Acquire).cast(),
            KERNEL_MODE,
            operation as u32,
        );
    }
}

/// `MmProbeAndLockPages` looks at the operation its caller means to
/// do: pages that cannot be written are locked for `IoReadAccess` and
/// refused for `IoWriteAccess` and `IoModifyAccess` with the access
/// violation Windows raises. Pages that can be written are locked for
/// all three. Returns the probes made.
fn read_only_probe() -> Result<u32, &'static str> {
    use crate::lib::memory::pt::Prot;
    use crate::memory::{self, map};
    let frame = memory::OwnedFrame::alloc().ok_or("no frames")?;
    let mut probes = 0;
    let mut check = |prot: Prot, writable: bool| -> Result<(), &'static str> {
        let mapping =
            map::KernelMapping::map_contiguous(frame.pa(), 1, prot).ok_or("map failed")?;
        let va = mapping.va();
        // SAFETY: a page mapped just above, and the MDL made for it
        // here, which is unlocked before it is freed.
        let verdict = unsafe {
            let mdl = IoAllocateMdl((va + 0x10) as *mut c_void, 32, 0, 0, core::ptr::null_mut());
            if mdl.is_null() {
                Err("no memory for an MDL")
            } else {
                PROBED.store(mdl, Ordering::Release);
                let mut verdict = Ok(());
                for operation in [IO_READ_ACCESS, IO_WRITE_ACCESS, IO_MODIFY_ACCESS] {
                    let raised = super::except::raises(
                        probe_for,
                        operation as usize,
                        STATUS_ACCESS_VIOLATION,
                    )
                    .is_ok();
                    let locked = (*mdl).MdlFlags & MDL_PAGES_LOCKED != 0;
                    if locked {
                        MmUnlockPages(mdl);
                    }
                    probes += 1;
                    let allowed = writable || operation == IO_READ_ACCESS;
                    if raised == allowed || locked != allowed {
                        verdict = Err(if allowed {
                            "pages were not locked for an access their mapping allows"
                        } else {
                            "read-only pages were locked for writing"
                        });
                    }
                }
                IoFreeMdl(mdl);
                verdict
            }
        };
        drop(mapping);
        verdict
    };
    let verdict = check(Prot::RO, false).and_then(|()| check(Prot::RW, true));
    drop(frame);
    verdict.map(|()| probes)
}

fn run(r: &mut Report, _: &BootInfo) {
    r.check("ob.current-thread", current_thread);
    match read_only_probe() {
        Ok(n) => r.ok_with("mm.probe-and-lock.read-only", format_args!("probes: {n}")),
        Err(why) => r.fail("mm.probe-and-lock.read-only", format_args!("{why}")),
    }
    match open_close_race() {
        Ok((opened, stolen)) => r.ok_with(
            "ob.handle.open-close-race",
            format_args!("handles opened: {opened}, closed by the other processor: {stolen}"),
        ),
        Err(why) => r.fail("ob.handle.open-close-race", format_args!("{why}")),
    }
    r.check("ps.thread.no-handle", thread_without_handle);
    match device_list() {
        Ok(n) => r.ok_with(
            "io.device-list",
            format_args!("devices created by two threads at once: {n}"),
        ),
        Err(why) => r.fail("io.device-list", format_args!("{why}")),
    }
    r.check("io.device-vpb", device_vpb);
    match mdl_fixed_size() {
        Ok(n) => r.ok_with("io.mdl.fixed-size", format_args!("pages described: {n}")),
        Err(why) => r.fail("io.mdl.fixed-size", format_args!("{why}")),
    }
    match open_delete() {
        Ok(n) => r.ok_with(
            "io.open-delete",
            format_args!("opens tried against a device being created and deleted: {n}"),
        ),
        Err(why) => r.fail("io.open-delete", format_args!("{why}")),
    }
    r.check("thread.wake-at-dispatch", wake_at_dispatch);
    r.check("work.driver-object", driver_object);
    r.check("work.queue-types", queue_types);
    r.check("rtl.avl.directory-enum", avl_directory_enum);
    r.check("rtl.hashtable.sig-zero", hashtable_sig_zero);
    r.check("io.mdl.advance-mapped", mdl_advance_mapped);
    r.check("io.fs.filter-notify", fs_filter_notify);
    r.check("fsrtl.ecp.quota-flag", ecp_quota_flag);
    r.check("io.cancel-file-open", cancel_file_open);
    r.check(
        "se.access-from-state.empty-sid",
        access_from_state_empty_sid,
    );
    r.check("ob.signal-wait.full-sem", signal_wait_full_sem);
    r.check("ob.auth.access-and-assign", ob_auth_access_and_assign);
    r.check("se.filter-token", se_filter_token);
    r.check("mm.session.arch-capability", mm_session_arch_capability);
    r.check("rtl.atom.win32-callout", rtl_atom_win32_callout);
    r.check("ps.win32.lifetime", win32_lifetime_hardening);
    r.check("ob.partition-type", ob_partition_type);
    r.check("ob.wait-multiple-abi", ob_wait_multiple_abi);
    r.check("io.fast-ioctl.user-probe", io_fast_ioctl_user_probe);
    r.check("io.thread-irp.cancel-pin", io_thread_irp_cancel_pin);
    r.check("io.wmi.query-block", io_wmi_query_block);
    r.check("io.completion.timeout", io_completion_timeout);
    r.check("io.completion.wait", io_completion_wait);
    r.check("io.alpc.receive-timeout", alpc_receive_timeout);
    r.check("io.alpc.driver-connect", alpc_driver_connect);
    r.check("tm.reg-tx.lifecycle", tm_reg_tx_lifecycle);
    r.check("po.info.capabilities", po_info_capabilities);
    r.check("etw.trace.control", etw_trace_control);
    r.check("ke.sync.audit", ke_sync_audit);
    r.check("ke.wait-packet.targets", wait_packet_targets);
    r.check("se.hardening.audit", se_hardening_audit);
    r.check("ob.audit", ob_audit);
    r.check("io.audit", io_audit);
    r.check("mm.audit", mm_audit);
    r.check("ps.audit", ps_audit);
    r.check("tm.audit", tm_audit);
    r.check("hal.audit", hal_audit);
}

/// `RtlEnumerateGenericTableLikeADirectory` must invoke `MatchFunction`
/// (skipping `STATUS_NO_MATCH` and stopping on `STATUS_NO_MORE_MATCHES`),
/// honor `Buffer` on an initial `NextFlag == 0` call, and re-examine
/// `RestartKey` when `NextFlag == 0` on a valid key.
fn avl_directory_enum() -> Result<(), &'static str> {
    use crate::rtl::exports::{
        RtlEnumerateGenericTableLikeADirectory, RtlInitializeGenericTableAvl,
        RtlInsertElementGenericTableAvl,
    };
    use nk_ntabi::rtl::{GENERIC_EQUAL, GENERIC_GREATER_THAN, GENERIC_LESS_THAN, RTL_AVL_TABLE};
    use nk_ntabi::status::{NTSTATUS, STATUS_SUCCESS};

    const STATUS_NO_MATCH: NTSTATUS = 0xC000_0272_u32 as NTSTATUS;
    const STATUS_NO_MORE_MATCHES: NTSTATUS = 0xC000_0273_u32 as NTSTATUS;
    const TAG: u32 = u32::from_le_bytes(*b"AvlT");

    /// # Safety
    /// `a` and `b` point to `u32` AVL table elements.
    unsafe extern "system" fn cmp(
        _table: *mut RTL_AVL_TABLE,
        a: *mut c_void,
        b: *mut c_void,
    ) -> u32 {
        // SAFETY: table elements are `u32`.
        let (x, y) = unsafe { (a.cast::<u32>().read(), b.cast::<u32>().read()) };
        if x < y {
            GENERIC_LESS_THAN
        } else if x > y {
            GENERIC_GREATER_THAN
        } else {
            GENERIC_EQUAL
        }
    }
    /// # Safety
    /// Called by the AVL table to allocate `bytes` of node storage.
    unsafe extern "system" fn alloc_fn(_table: *mut RTL_AVL_TABLE, bytes: u32) -> *mut c_void {
        pool::alloc(bytes as usize, TAG).cast()
    }
    /// # Safety
    /// `ptr` came from `alloc_fn`.
    unsafe extern "system" fn free_fn(_table: *mut RTL_AVL_TABLE, ptr: *mut c_void) {
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { pool::free(ptr.cast()) }.ok();
    }
    /// Match only even numbers <= 6; stop with `STATUS_NO_MORE_MATCHES` above 6.
    ///
    /// # Safety
    /// `user_data` points to a `u32` AVL table element.
    unsafe extern "system" fn match_even_le6(
        _table: *mut RTL_AVL_TABLE,
        user_data: *mut c_void,
        _match_data: *mut c_void,
    ) -> NTSTATUS {
        // SAFETY: table elements are `u32`.
        let v = unsafe { user_data.cast::<u32>().read() };
        if v > 6 {
            STATUS_NO_MORE_MATCHES
        } else if v % 2 == 0 {
            STATUS_SUCCESS
        } else {
            STATUS_NO_MATCH
        }
    }

    let mut table = core::mem::MaybeUninit::<RTL_AVL_TABLE>::zeroed();
    // SAFETY: `table` is stack-owned and initialized before use.
    let res = unsafe {
        RtlInitializeGenericTableAvl(
            table.as_mut_ptr(),
            Some(cmp),
            Some(alloc_fn),
            Some(free_fn),
            core::ptr::null_mut(),
        );
        let t = table.as_mut_ptr();
        for mut v in 1u32..=8 {
            let mut new_elem = 0u8;
            RtlInsertElementGenericTableAvl(
                t,
                (&raw mut v).cast(),
                size_of::<u32>() as u32,
                &raw mut new_elem,
            );
        }

        // 1. Initial call with `Buffer = 3`, `NextFlag = 0`, `MatchFunction`:
        //    must seek to >= 3 (skipping 1, 2), skip odd 3, match 4, skip 5,
        //    match 6, and stop at 7 (`STATUS_NO_MORE_MATCHES`).
        let mut restart = core::ptr::null_mut();
        let mut del_count = 0u32;
        let mut start_key = 3u32;
        let mut got = alloc::vec::Vec::new();
        let mut next_flag = 0u32;
        loop {
            let p = RtlEnumerateGenericTableLikeADirectory(
                t,
                match_even_le6 as *const c_void,
                core::ptr::null_mut(),
                next_flag,
                &raw mut restart,
                &raw mut del_count,
                (&raw mut start_key).cast(),
            );
            if p.is_null() {
                break;
            }
            got.push(p.cast::<u32>().read());
            next_flag = 1;
        }
        if got != [4, 6] {
            Err("MatchFunction or Buffer seek returned wrong elements")
        } else {
            // 2. Valid `RestartKey` with `NextFlag = 0` must re-return the same element.
            let mut rk = core::ptr::null_mut();
            let mut dc = 0u32;
            let first = RtlEnumerateGenericTableLikeADirectory(
                t,
                core::ptr::null(),
                core::ptr::null_mut(),
                0,
                &raw mut rk,
                &raw mut dc,
                core::ptr::null_mut(),
            );
            let again = RtlEnumerateGenericTableLikeADirectory(
                t,
                core::ptr::null(),
                core::ptr::null_mut(),
                0,
                &raw mut rk,
                &raw mut dc,
                core::ptr::null_mut(),
            );
            if first.is_null() || again != first {
                Err("NextFlag == 0 on valid RestartKey stepped instead of re-returning")
            } else {
                Ok(())
            }
        }
    };
    // Free all elements cleanly.
    // SAFETY: table was initialized above.
    unsafe {
        let t = table.as_mut_ptr();
        for mut v in 1u32..=8 {
            crate::rtl::exports::RtlDeleteElementGenericTableAvl(t, (&raw mut v).cast());
        }
    }
    res
}

/// `RtlInsertEntryHashTable` must insert and return `TRUE` even for
/// `Signature == 0` (matching pinned Windows 10 `ntoskrnl.exe`), so callers
/// that ignore the return value can still safely `RtlRemoveEntryHashTable`,
/// while `RtlLookupEntryHashTable(..., 0, &ctx)` still initializes `ctx`.
fn hashtable_sig_zero() -> Result<(), &'static str> {
    use crate::rtl::exports::{
        RtlCreateHashTable, RtlDeleteHashTable, RtlEndWeakEnumerationHashTable,
        RtlInitWeakEnumerationHashTable, RtlInsertEntryHashTable, RtlLookupEntryHashTable,
        RtlRemoveEntryHashTable, RtlWeaklyEnumerateEntryHashTable,
    };
    use nk_ntabi::rtl::{
        RTL_DYNAMIC_HASH_TABLE, RTL_DYNAMIC_HASH_TABLE_CONTEXT, RTL_DYNAMIC_HASH_TABLE_ENTRY,
        RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
    };

    let mut ht: *mut RTL_DYNAMIC_HASH_TABLE = core::ptr::null_mut();
    // SAFETY: kernel pool allocation managed by `RtlCreateHashTable`/`RtlDeleteHashTable`.
    unsafe {
        if RtlCreateHashTable(&raw mut ht, 0, 0) == 0 || ht.is_null() {
            return Err("RtlCreateHashTable failed");
        }
        let mut e0 = core::mem::zeroed::<RTL_DYNAMIC_HASH_TABLE_ENTRY>();
        let mut ctx = core::mem::zeroed::<RTL_DYNAMIC_HASH_TABLE_CONTEXT>();
        if RtlInsertEntryHashTable(ht, &raw mut e0, 0, &raw mut ctx) == 0 {
            RtlDeleteHashTable(ht);
            return Err("RtlInsertEntryHashTable rejected Signature == 0");
        }
        if (*ht).NumEntries != 1 {
            RtlRemoveEntryHashTable(ht, &raw mut e0, &raw mut ctx);
            RtlDeleteHashTable(ht);
            return Err("NumEntries not incremented for Signature == 0");
        }
        let mut lctx = core::mem::zeroed::<RTL_DYNAMIC_HASH_TABLE_CONTEXT>();
        let found = RtlLookupEntryHashTable(ht, 0, &raw mut lctx);
        if !found.is_null() || lctx.ChainHead.is_null() {
            RtlRemoveEntryHashTable(ht, &raw mut e0, &raw mut ctx);
            RtlDeleteHashTable(ht);
            return Err("RtlLookupEntryHashTable(0) did not populate context or returned sentinel");
        }
        RtlRemoveEntryHashTable(ht, &raw mut e0, &raw mut ctx);

        // Also verify weak enumeration allows removing every returned entry safely.
        let mut entries = [core::mem::zeroed::<RTL_DYNAMIC_HASH_TABLE_ENTRY>(); 4];
        for (i, e) in entries.iter_mut().enumerate() {
            RtlInsertEntryHashTable(ht, e, (i + 1) * 17, core::ptr::null_mut());
        }
        let mut en = core::mem::zeroed::<RTL_DYNAMIC_HASH_TABLE_ENUMERATOR>();
        RtlInitWeakEnumerationHashTable(ht, &raw mut en);
        let mut removed = 0usize;
        loop {
            let p = RtlWeaklyEnumerateEntryHashTable(ht, &raw mut en);
            if p.is_null() {
                break;
            }
            RtlRemoveEntryHashTable(ht, p, core::ptr::null_mut());
            removed += 1;
            if removed > 10 {
                break;
            }
        }
        RtlEndWeakEnumerationHashTable(ht, &raw mut en);
        RtlDeleteHashTable(ht);
        if removed != 4 {
            return Err("weak enumeration remove-during-iteration missed entries");
        }
    }
    Ok(())
}

/// `MmAdvanceMdl` on a locked, system-mapped 2-page MDL advanced by one full
/// page must succeed, re-map the remaining page cleanly, and preserve
/// `MDL.Process` until the final `MmUnlockPages`.
fn mdl_advance_mapped() -> Result<(), &'static str> {
    use crate::io::exports::{MmAdvanceMdl, MmMapLockedPagesSpecifyCache};
    use crate::lib::memory::pt::Prot;
    use crate::memory::{self, map};
    use nk_ntabi::io::{MDL_MAPPED_TO_SYSTEM_VA, MDL_PAGES_LOCKED};
    use nk_ntabi::status::STATUS_SUCCESS;

    const PAGE: usize = 4096;
    let Some(f0) = memory::OwnedFrame::alloc() else {
        return Err("out of frames");
    };
    let Some(f1) = memory::OwnedFrame::alloc() else {
        return Err("out of frames");
    };
    let Some(mut mapping) = map::KernelMapping::reserve(2) else {
        return Err("out of kernel VA");
    };
    if mapping.map_page(0, f0.pa(), Prot::RW).is_err()
        || mapping.map_page(1, f1.pa(), Prot::RW).is_err()
    {
        return Err("map failed");
    }
    let va = mapping.va();
    // SAFETY: `va` is a fresh 2-page kernel VA range; `f0` and `f1` are our frames.
    unsafe {
        (va as *mut u8).write(0xAA);
        ((va + PAGE as u64) as *mut u8).write(0x55);

        let mdl = IoAllocateMdl(
            va as *mut c_void,
            (2 * PAGE) as u32,
            0,
            0,
            core::ptr::null_mut(),
        );
        if mdl.is_null() {
            return Err("IoAllocateMdl failed");
        }
        // Lock pages via kernel-mode probe and map into system VA.
        crate::io::exports::MmProbeAndLockProcessPages(
            mdl,
            crate::process::process::CurrentProcess::get()
                .ok_or("no current process")?
                .ptr(),
            KERNEL_MODE,
            IO_READ_ACCESS,
        );
        let mapped = MmMapLockedPagesSpecifyCache(mdl, KERNEL_MODE, 1, core::ptr::null_mut(), 0, 0);
        let check = if mapped.is_null() || mapped.cast::<u8>().read() != 0xAA {
            Err("initial system mapping failed")
        } else {
            // 1. Mapped advance by one full page must succeed and re-map page 1.
            let st = MmAdvanceMdl(mdl, PAGE as u32);
            if st != STATUS_SUCCESS {
                Err("MmAdvanceMdl failed on mapped MDL advanced by one page")
            } else if (*mdl).MdlFlags & MDL_MAPPED_TO_SYSTEM_VA == 0
                || (*mdl).MappedSystemVa.is_null()
                || (*mdl).MappedSystemVa.cast::<u8>().read() != 0x55
            {
                Err("MmAdvanceMdl left invalid MappedSystemVa after page advance")
            } else {
                Ok(())
            }
        };
        if (*mdl).MdlFlags & MDL_PAGES_LOCKED != 0 {
            if (*mdl).MappedSystemVa.is_null() {
                (*mdl).MdlFlags &= !MDL_MAPPED_TO_SYSTEM_VA;
            }
            MmUnlockPages(mdl);
        }
        IoFreeMdl(mdl);

        // 2. Partial unlock of a user-locked MDL (`Process != null`) must
        //    preserve `MDL.Process` until the final `MmUnlockPages`.
        let user_check = if check.is_ok() {
            let umdl = IoAllocateMdl(
                va as *mut c_void,
                (2 * PAGE) as u32,
                0,
                0,
                core::ptr::null_mut(),
            );
            if umdl.is_null() {
                Err("IoAllocateMdl (user) failed")
            } else {
                // Pin both frames via the user PFN path (`pfn::pin_frame`) and
                // record them in `umdl` with a non-null `Process`.
                let p0 = f0.pfn();
                let p1 = f1.pfn();
                memory::pfn::pin_frame_for_test(p0, false).ok();
                memory::pfn::pin_frame_for_test(p1, false).ok();
                let pfns = umdl.add(1).cast::<u64>();
                pfns.add(0).write(p0.raw());
                pfns.add(1).write(p1.raw());
                let proc_ptr = crate::process::process::CurrentProcess::get()
                    .ok_or("no current process")?
                    .ptr();
                (*umdl).Process = proc_ptr.cast();
                (*umdl).MdlFlags |= MDL_PAGES_LOCKED;

                let st = MmAdvanceMdl(umdl, PAGE as u32);
                let proc_kept = (*umdl).Process == proc_ptr.cast();
                if (*umdl).MdlFlags & MDL_PAGES_LOCKED != 0 {
                    MmUnlockPages(umdl);
                }
                let proc_cleared = (*umdl).Process.is_null();
                IoFreeMdl(umdl);
                if st != STATUS_SUCCESS || !proc_kept || !proc_cleared {
                    Err("MmAdvanceMdl cleared MDL.Process on partial user-MDL unlock")
                } else {
                    Ok(())
                }
            }
        } else {
            check
        };

        drop(mapping);
        drop(f0);
        drop(f1);
        user_check
    }
}

/// `IoEnumerateRegisteredFiltersList` takes a byte size (not element count),
/// and `IoUnregisterFileSystem` must notify registered callbacks with
/// `FsActive == 0`.
fn fs_filter_notify() -> Result<(), &'static str> {
    use crate::io::exports::{
        IoEnumerateRegisteredFiltersList, IoRegisterFileSystem,
        IoRegisterFsRegistrationChangeMountAware, IoUnregisterFileSystem,
        IoUnregisterFsRegistrationChange,
    };
    use nk_ntabi::io::FILE_DEVICE_DISK_FILE_SYSTEM;
    use nk_ntabi::status::{STATUS_BUFFER_TOO_SMALL, STATUS_SUCCESS};

    static ACTIVE_SEEN: AtomicU32 = AtomicU32::new(0);
    static INACTIVE_SEEN: AtomicU32 = AtomicU32::new(0);
    static TARGET_DEV: AtomicPtr<DEVICE_OBJECT> = AtomicPtr::new(core::ptr::null_mut());

    /// # Safety
    /// Called by `io::fs` with a live control `DEVICE_OBJECT`.
    unsafe extern "C" fn cb1(dev: *mut DEVICE_OBJECT, active: u8) {
        if dev == TARGET_DEV.load(Ordering::Acquire) {
            if active != 0 {
                ACTIVE_SEEN.fetch_add(1, Ordering::AcqRel);
            } else {
                INACTIVE_SEEN.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
    /// # Safety
    /// Called by `io::fs` with a live control `DEVICE_OBJECT`.
    unsafe extern "C" fn cb2(_dev: *mut DEVICE_OBJECT, _active: u8) {}

    let drv_size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let Some(drv1_body) =
        crate::object::object::create(&crate::object::object::DRIVER_TYPE, drv_size)
    else {
        return Err("no test driver");
    };
    let Some(drv2_body) =
        crate::object::object::create(&crate::object::object::DRIVER_TYPE, drv_size)
    else {
        // SAFETY: `drv1_body` was created above.
        unsafe { ObfDereferenceObject(drv1_body.cast()) };
        return Err("no test driver 2");
    };
    let drv1 = drv1_body.cast::<DRIVER_OBJECT>();
    let drv2 = drv2_body.cast::<DRIVER_OBJECT>();
    let mut ctrl = core::ptr::null_mut();
    // SAFETY: `drv1`/`drv2` are live `DRIVER_OBJECT`s; `ctrl` is cleaned up below.
    unsafe {
        if IoCreateDevice(
            drv1,
            0,
            core::ptr::null(),
            FILE_DEVICE_DISK_FILE_SYSTEM,
            0,
            0,
            &raw mut ctrl,
        ) != STATUS_SUCCESS
        {
            ObfDereferenceObject(drv2.cast());
            ObfDereferenceObject(drv1.cast());
            return Err("IoCreateDevice failed");
        }
        TARGET_DEV.store(ctrl, Ordering::Release);
        ACTIVE_SEEN.store(0, Ordering::Release);
        INACTIVE_SEEN.store(0, Ordering::Release);

        let _ = IoRegisterFsRegistrationChangeMountAware(drv1, Some(cb1), 0);
        let _ = IoRegisterFsRegistrationChangeMountAware(drv2, Some(cb2), 0);

        // Pass an 8-byte buffer (room for 1 pointer) while >= 2 drivers are
        // registered: must return STATUS_BUFFER_TOO_SMALL and MUST NOT overwrite
        // sentinel slot [1].
        let sentinel = core::ptr::without_provenance_mut::<DRIVER_OBJECT>(0xDEAD_BEEF);
        let mut buf = [core::ptr::null_mut::<DRIVER_OBJECT>(), sentinel];
        let mut actual = 0u32;
        let st = IoEnumerateRegisteredFiltersList(
            buf.as_mut_ptr(),
            size_of::<*mut DRIVER_OBJECT>() as u32,
            &raw mut actual,
        );
        let enum_ok = st == STATUS_BUFFER_TOO_SMALL && actual >= 2 && buf[1] == sentinel;
        if buf[1] != sentinel {
            // Undo any references leaked by an overrun.
            for &p in &buf {
                if !p.is_null() && p != sentinel {
                    ObfDereferenceObject(p.cast());
                }
            }
        }

        IoRegisterFileSystem(ctrl);
        IoUnregisterFileSystem(ctrl);
        let active = ACTIVE_SEEN.load(Ordering::Acquire);
        let inactive = INACTIVE_SEEN.load(Ordering::Acquire);

        IoUnregisterFsRegistrationChange(drv1, Some(cb1));
        IoUnregisterFsRegistrationChange(drv2, Some(cb2));
        TARGET_DEV.store(core::ptr::null_mut(), Ordering::Release);
        IoDeleteDevice(ctrl);
        ObfDereferenceObject(drv2.cast());
        ObfDereferenceObject(drv1.cast());

        if !enum_ok {
            Err(
                "IoEnumerateRegisteredFiltersList treated byte size as slot count or overran buffer",
            )
        } else if active == 0 || inactive == 0 {
            Err("IoUnregisterFileSystem did not send FsActive == 0 notification")
        } else {
            Ok(())
        }
    }
}

/// `FsRtlAllocateExtraCreateParameter` bit `0x1` is `CHARGE_QUOTA`, not
/// user-mode origin.
fn ecp_quota_flag() -> Result<(), &'static str> {
    use crate::fsrtl::exports::{
        FsRtlAllocateExtraCreateParameter, FsRtlFreeExtraCreateParameter, FsRtlIsEcpFromUserMode,
    };
    use nk_ntabi::ex::GUID;
    use nk_ntabi::status::STATUS_SUCCESS;

    const FSRTL_ALLOCATE_ECP_FLAG_CHARGE_QUOTA: u32 = 0x1;
    let guid = GUID {
        Data1: 0x1122_3344,
        Data2: 0x5566,
        Data3: 0x7788,
        Data4: [1, 2, 3, 4, 5, 6, 7, 8],
    };
    let mut ctx = core::ptr::null_mut();
    // SAFETY: local GUID and output pointer; freed immediately.
    unsafe {
        if FsRtlAllocateExtraCreateParameter(
            &raw const guid,
            16,
            FSRTL_ALLOCATE_ECP_FLAG_CHARGE_QUOTA,
            None,
            u32::from_le_bytes(*b"EcpT"),
            &raw mut ctx,
        ) != STATUS_SUCCESS
        {
            return Err("FsRtlAllocateExtraCreateParameter failed");
        }
        let from_user = FsRtlIsEcpFromUserMode(ctx);
        FsRtlFreeExtraCreateParameter(ctx);
        if from_user != 0 {
            return Err("CHARGE_QUOTA flag was misinterpreted as user-mode ECP");
        }
    }
    Ok(())
}

/// `IoCancelFileOpen` must send cleanup/close directly to `device_object`
/// (never re-entering an attached upper filter) and set
/// `FO_FILE_OPEN_CANCELLED` rather than `FO_HANDLE_CREATED`.
fn cancel_file_open() -> Result<(), &'static str> {
    use crate::io::exports::IoCancelFileOpen;
    use crate::io::exports::IofCompleteRequest;
    use crate::io::exports::{IoAttachDeviceToDeviceStack, IoDetachDevice};
    use nk_ntabi::io::{
        FILE_OBJECT, FO_FILE_OPEN_CANCELLED, FO_HANDLE_CREATED, IRP, IRP_MJ_CLEANUP, IRP_MJ_CLOSE,
    };
    use nk_ntabi::status::{NTSTATUS, STATUS_SUCCESS};
    const FILE_DEVICE_UNKNOWN: u32 = 0x22;

    static LOWER_CLEANUP: AtomicU32 = AtomicU32::new(0);
    static LOWER_CLOSE: AtomicU32 = AtomicU32::new(0);
    static UPPER_HIT: AtomicU32 = AtomicU32::new(0);

    /// # Safety
    /// Standard I/O dispatch routine for our lower test device.
    unsafe extern "C" fn lower_dispatch(_dev: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
        // SAFETY: IRP is live with a valid current stack location.
        unsafe {
            let loc = (*irp).CurrentStackLocation;
            match (*loc).MajorFunction {
                IRP_MJ_CLEANUP => {
                    LOWER_CLEANUP.fetch_add(1, Ordering::AcqRel);
                }
                IRP_MJ_CLOSE => {
                    LOWER_CLOSE.fetch_add(1, Ordering::AcqRel);
                }
                _ => {}
            }
            (*irp).IoStatus.Status = STATUS_SUCCESS;
            (*irp).IoStatus.Information = 0;
            IofCompleteRequest(irp, 0);
        }
        STATUS_SUCCESS
    }
    /// # Safety
    /// Standard I/O dispatch routine for our upper filter device.
    unsafe extern "C" fn upper_dispatch(_dev: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
        UPPER_HIT.fetch_add(1, Ordering::AcqRel);
        // SAFETY: complete cleanly so the test finishes even when buggy.
        unsafe {
            (*irp).IoStatus.Status = STATUS_SUCCESS;
            (*irp).IoStatus.Information = 0;
            IofCompleteRequest(irp, 0);
        }
        STATUS_SUCCESS
    }

    let drv_size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let Some(lower_body) =
        crate::object::object::create(&crate::object::object::DRIVER_TYPE, drv_size)
    else {
        return Err("no lower driver");
    };
    let Some(upper_body) =
        crate::object::object::create(&crate::object::object::DRIVER_TYPE, drv_size)
    else {
        // SAFETY: `lower_body` was created above.
        unsafe { ObfDereferenceObject(lower_body.cast()) };
        return Err("no upper driver");
    };
    let lower_drv = lower_body.cast::<DRIVER_OBJECT>();
    let upper_drv = upper_body.cast::<DRIVER_OBJECT>();
    LOWER_CLEANUP.store(0, Ordering::Release);
    LOWER_CLOSE.store(0, Ordering::Release);
    UPPER_HIT.store(0, Ordering::Release);

    let mut lower = core::ptr::null_mut();
    let mut upper = core::ptr::null_mut();
    // SAFETY: stack-owned `FILE_OBJECT` and kernel-created devices cleaned up below.
    unsafe {
        (*lower_drv).MajorFunction[usize::from(IRP_MJ_CLEANUP)] =
            crate::kcore::seh::DriverFn::some(lower_dispatch);
        (*lower_drv).MajorFunction[usize::from(IRP_MJ_CLOSE)] =
            crate::kcore::seh::DriverFn::some(lower_dispatch);
        (*upper_drv).MajorFunction[usize::from(IRP_MJ_CLEANUP)] =
            crate::kcore::seh::DriverFn::some(upper_dispatch);
        (*upper_drv).MajorFunction[usize::from(IRP_MJ_CLOSE)] =
            crate::kcore::seh::DriverFn::some(upper_dispatch);

        if IoCreateDevice(
            lower_drv,
            0,
            core::ptr::null(),
            FILE_DEVICE_UNKNOWN,
            0,
            0,
            &raw mut lower,
        ) != STATUS_SUCCESS
            || IoCreateDevice(
                upper_drv,
                0,
                core::ptr::null(),
                FILE_DEVICE_UNKNOWN,
                0,
                0,
                &raw mut upper,
            ) != STATUS_SUCCESS
        {
            if !lower.is_null() {
                IoDeleteDevice(lower);
            }
            ObfDereferenceObject(upper_drv.cast());
            ObfDereferenceObject(lower_drv.cast());
            return Err("IoCreateDevice failed");
        }
        (*lower)
            .Flags
            .fetch_and(!nk_ntabi::io::DO_DEVICE_INITIALIZING, Ordering::AcqRel);
        (*upper)
            .Flags
            .fetch_and(!nk_ntabi::io::DO_DEVICE_INITIALIZING, Ordering::AcqRel);
        let attached = IoAttachDeviceToDeviceStack(upper, lower);
        if attached != lower {
            IoDeleteDevice(upper);
            IoDeleteDevice(lower);
            ObfDereferenceObject(upper_drv.cast());
            ObfDereferenceObject(lower_drv.cast());
            return Err("IoAttachDeviceToDeviceStack failed");
        }

        let mut fo = core::mem::zeroed::<FILE_OBJECT>();
        fo.DeviceObject = lower;
        crate::kcore::wait::init_event_raw(
            &raw mut fo.Event,
            crate::kcore::EventKind::Notification,
            false,
        );

        IoCancelFileOpen(lower, &raw mut fo);

        IoDetachDevice(lower);
        IoDeleteDevice(upper);
        IoDeleteDevice(lower);
        ObfDereferenceObject(upper_drv.cast());
        ObfDereferenceObject(lower_drv.cast());

        let flags = fo.Flags.load(Ordering::Acquire);
        if UPPER_HIT.load(Ordering::Acquire) != 0 {
            return Err("IoCancelFileOpen sent IRPs to the attached upper filter");
        }
        if LOWER_CLEANUP.load(Ordering::Acquire) != 1 || LOWER_CLOSE.load(Ordering::Acquire) != 1 {
            return Err("IoCancelFileOpen did not send cleanup + close to DeviceObject");
        }
        if flags & FO_FILE_OPEN_CANCELLED == 0 || flags & FO_HANDLE_CREATED != 0 {
            return Err("IoCancelFileOpen set wrong FILE_OBJECT flags");
        }
    }
    Ok(())
}

/// `SeAccessCheckFromState` must never fail open to `LOCAL_SYSTEM` when
/// `TOKEN_ACCESS_INFORMATION.SidHash` is null/empty, and must enforce
/// `RestrictedSidHash` when present.
fn access_from_state_empty_sid() -> Result<(), &'static str> {
    use crate::lib::security::token::{ANONYMOUS_LOGON, LOCAL_SYSTEM};
    use crate::security::exports::RtlCreateAcl;
    use crate::security::exports::SeAccessCheckFromState;
    use crate::security::exports::{
        RtlAddAccessAllowedAce, RtlCreateSecurityDescriptor, RtlSetDaclSecurityDescriptor,
        RtlSetOwnerSecurityDescriptor,
    };
    use nk_ntabi::io::USER_MODE;
    use nk_ntabi::ob::GENERIC_MAPPING;
    use nk_ntabi::se::{
        SECURITY_DESCRIPTOR, SID_AND_ATTRIBUTES, SID_AND_ATTRIBUTES_HASH, TOKEN_ACCESS_INFORMATION,
    };
    use nk_ntabi::status::{STATUS_ACCESS_DENIED, STATUS_SUCCESS};

    const READ_RIGHT: u32 = 0x0001;
    let mapping = GENERIC_MAPPING {
        GenericRead: READ_RIGHT,
        GenericWrite: 0x0002,
        GenericExecute: 0x0004,
        GenericAll: 0x0007,
    };

    // Build a SYSTEM-only security descriptor.
    // SAFETY: `SECURITY_DESCRIPTOR` is all-zeros valid before init.
    let mut sd = unsafe { core::mem::zeroed::<SECURITY_DESCRIPTOR>() };
    let mut acl = [0u8; 128];
    let mut sys_sid = LOCAL_SYSTEM;
    let mut anon_sid = ANONYMOUS_LOGON;
    // SAFETY: stack-owned SD, ACL, and SIDs.
    unsafe {
        let sd_ptr = (&raw mut sd).cast::<c_void>();
        if RtlCreateSecurityDescriptor(&raw mut sd, 1) != STATUS_SUCCESS
            || RtlCreateAcl(acl.as_mut_ptr().cast(), acl.len() as u32, 2) != STATUS_SUCCESS
            || RtlAddAccessAllowedAce(acl.as_mut_ptr(), 2, READ_RIGHT, sys_sid.as_mut_ptr().cast())
                != STATUS_SUCCESS
            || RtlSetOwnerSecurityDescriptor(&raw mut sd, sys_sid.as_mut_ptr().cast(), 0)
                != STATUS_SUCCESS
            || RtlSetDaclSecurityDescriptor(&raw mut sd, 1, acl.as_mut_ptr().cast(), 0)
                != STATUS_SUCCESS
        {
            return Err("failed to build SYSTEM-only SD");
        }

        // 1. Empty `TOKEN_ACCESS_INFORMATION` (SidHash == null) must be denied.
        let empty_tai = core::mem::zeroed::<TOKEN_ACCESS_INFORMATION>();
        let mut granted = 0u32;
        let mut status = 0i32;
        let ok = SeAccessCheckFromState(
            sd_ptr,
            &raw const empty_tai,
            core::ptr::null(),
            READ_RIGHT,
            0,
            core::ptr::null_mut(),
            &raw const mapping,
            USER_MODE,
            &raw mut granted,
            &raw mut status,
        );
        if ok != 0 || status != STATUS_ACCESS_DENIED {
            return Err("empty TOKEN_ACCESS_INFORMATION failed open as SYSTEM");
        }

        // 2. SYSTEM primary SID restricted by an ANONYMOUS_LOGON RestrictedSidHash
        //    must be denied against a SYSTEM-only DACL.
        let mut normal_attr = SID_AND_ATTRIBUTES {
            Sid: sys_sid.as_mut_ptr().cast(),
            Attributes: 0,
        };
        let mut normal_hash = core::mem::zeroed::<SID_AND_ATTRIBUTES_HASH>();
        normal_hash.SidCount = 1;
        normal_hash.SidAttr = &raw mut normal_attr;

        let mut restr_attr = SID_AND_ATTRIBUTES {
            Sid: anon_sid.as_mut_ptr().cast(),
            Attributes: 0,
        };
        let mut restr_hash = core::mem::zeroed::<SID_AND_ATTRIBUTES_HASH>();
        restr_hash.SidCount = 1;
        restr_hash.SidAttr = &raw mut restr_attr;

        let mut restricted_tai = core::mem::zeroed::<TOKEN_ACCESS_INFORMATION>();
        restricted_tai.SidHash = &raw mut normal_hash;
        restricted_tai.RestrictedSidHash = &raw mut restr_hash;

        granted = 0;
        status = 0;
        let ok2 = SeAccessCheckFromState(
            sd_ptr,
            &raw const restricted_tai,
            core::ptr::null(),
            READ_RIGHT,
            0,
            core::ptr::null_mut(),
            &raw const mapping,
            USER_MODE,
            &raw mut granted,
            &raw mut status,
        );
        if ok2 != 0 || status != STATUS_ACCESS_DENIED {
            return Err("RestrictedSidHash was ignored by SeAccessCheckFromState");
        }
    }
    Ok(())
}

/// `NtSignalAndWaitForSingleObject` on an already-full semaphore must return
/// `STATUS_SEMAPHORE_LIMIT_EXCEEDED` instead of bugchecking via
/// `KeReleaseSemaphore`.
fn signal_wait_full_sem() -> Result<(), &'static str> {
    use crate::syscall::nt::{NtCreateEvent, NtCreateSemaphore, NtSignalAndWaitForSingleObject};
    use crate::syscall::zw::ZwClose;
    use nk_ntabi::status::{STATUS_SEMAPHORE_LIMIT_EXCEEDED, STATUS_SUCCESS};

    let mut sem = nk_ntabi::ob::Handle::NULL;
    let mut ev = nk_ntabi::ob::Handle::NULL;
    let timeout: i64 = 0;
    // SAFETY: stack-owned output handles and timeout.
    unsafe {
        if NtCreateSemaphore(&raw mut sem, 0x001F_0003, core::ptr::null(), 1, 1) != STATUS_SUCCESS {
            return Err("NtCreateSemaphore failed");
        }
        if NtCreateEvent(&raw mut ev, 0x001F_0003, core::ptr::null(), 0, 1) != STATUS_SUCCESS {
            let _ = ZwClose(sem);
            return Err("NtCreateEvent failed");
        }
        let st = NtSignalAndWaitForSingleObject(sem, ev, 0, &raw const timeout);
        let _ = ZwClose(ev);
        let _ = ZwClose(sem);
        if st != STATUS_SEMAPHORE_LIMIT_EXCEEDED {
            return Err(
                "NtSignalAndWaitForSingleObject on full semaphore did not return STATUS_SEMAPHORE_LIMIT_EXCEEDED",
            );
        }
    }
    Ok(())
}

/// `ObAssignSecurity`, `ObCheckObjectAccess`, and `ObCheckCreateObjectAccess`
/// must enforce real security descriptors (including parent inheritance)
/// instead of unconditionally succeeding.
fn ob_auth_access_and_assign() -> Result<(), &'static str> {
    use crate::lib::security::token::{
        ANONYMOUS_LOGON, LOCAL_SYSTEM, SidAndAttributes, Token, TokenType,
    };
    use crate::object::exports::{
        ObAssignSecurity, ObCheckCreateObjectAccess, ObCheckObjectAccess,
    };
    use crate::object::object::EVENT_TYPE;
    use crate::security::exports::RtlCreateAcl;
    use crate::security::exports::{
        RtlAddAccessAllowedAce, RtlCreateSecurityDescriptor, RtlSetDaclSecurityDescriptor,
        RtlSetOwnerSecurityDescriptor,
    };
    use nk_ntabi::io::USER_MODE;
    use nk_ntabi::ob::GENERIC_MAPPING;
    use nk_ntabi::se::{ACCESS_STATE, AUX_ACCESS_DATA, SECURITY_DESCRIPTOR};
    use nk_ntabi::status::{STATUS_ACCESS_DENIED, STATUS_SUCCESS};

    const READ_RIGHT: u32 = 0x0001;
    let mapping = GENERIC_MAPPING {
        GenericRead: READ_RIGHT,
        GenericWrite: 0x0002,
        GenericExecute: 0x0004,
        GenericAll: 0x0007,
    };

    // Build a SYSTEM-only security descriptor.
    // SAFETY: `SECURITY_DESCRIPTOR` is all-zeros valid before init.
    let mut sd = unsafe { core::mem::zeroed::<SECURITY_DESCRIPTOR>() };
    let mut acl = [0u8; 128];
    let mut sys_sid = LOCAL_SYSTEM;
    let Some(obj) = crate::object::object::create(&EVENT_TYPE, size_of::<KEVENT>()) else {
        return Err("failed to allocate test object");
    };
    let Some(child) = crate::object::object::create(&EVENT_TYPE, size_of::<KEVENT>()) else {
        // SAFETY: creator's sole reference.
        unsafe { ObfDereferenceObject(obj.cast()) };
        return Err("failed to allocate child object");
    };

    let anon_tok = Token {
        user: SidAndAttributes {
            sid: crate::lib::security::Sid::from_slice(&ANONYMOUS_LOGON)
                .expect("valid well-known SID"),
            attributes: 0,
        },
        groups: alloc::vec::Vec::new(),
        restricted_sids: alloc::vec::Vec::new(),
        restricted: false,
        write_restricted: false,
        origin: 0,
        mandatory_policy: 1,
        ui_access: 0,
        virtualization_allowed: 0,
        virtualization_enabled: 0,
        is_appcontainer: false,
        appcontainer_number: 0,
        package_sid: None,
        capabilities: alloc::vec::Vec::new(),
        privileges: alloc::vec::Vec::new(),
        owner: crate::lib::security::Sid::from_slice(&ANONYMOUS_LOGON)
            .expect("valid well-known SID"),
        primary_group: crate::lib::security::Sid::from_slice(&ANONYMOUS_LOGON)
            .expect("valid well-known SID"),
        default_dacl: None,
        token_type: TokenType::Primary,
        impersonation_level: 0,
        token_id: 0,
        authentication_id: 0x3E6,
        modified_id: 0,
        expiration_time: i64::MAX,
        session_id: 0,
        dynamic_charged: 0,
        dynamic_available: 0,
    };
    let Some(anon_body) = crate::security::token::create(anon_tok) else {
        // SAFETY: creator references.
        unsafe {
            ObfDereferenceObject(child.cast());
            ObfDereferenceObject(obj.cast());
        }
        return Err("failed to create anonymous token");
    };

    let res: Result<(), &'static str> = (|| {
        // SAFETY: stack SDs and live test objects.
        unsafe {
            let sd_ptr = (&raw mut sd).cast::<c_void>();
            if RtlCreateSecurityDescriptor(&raw mut sd, 1) != STATUS_SUCCESS
                || RtlCreateAcl(acl.as_mut_ptr().cast(), acl.len() as u32, 2) != STATUS_SUCCESS
                || RtlAddAccessAllowedAce(
                    acl.as_mut_ptr(),
                    2,
                    READ_RIGHT,
                    sys_sid.as_mut_ptr().cast(),
                ) != STATUS_SUCCESS
                || RtlSetOwnerSecurityDescriptor(&raw mut sd, sys_sid.as_mut_ptr().cast(), 0)
                    != STATUS_SUCCESS
                || RtlSetDaclSecurityDescriptor(&raw mut sd, 1, acl.as_mut_ptr().cast(), 0)
                    != STATUS_SUCCESS
            {
                return Err("failed to build SYSTEM-only SD");
            }

            // 1. `ObAssignSecurity` with explicit SD stores a descriptor on `obj`.
            let mut state = core::mem::zeroed::<ACCESS_STATE>();
            let mut aux = core::mem::zeroed::<AUX_ACCESS_DATA>();
            if crate::security::exports::SeCreateAccessState(
                &raw mut state,
                &raw mut aux,
                READ_RIGHT,
                &raw const mapping,
            ) != STATUS_SUCCESS
            {
                return Err("SeCreateAccessState failed");
            }
            let assign_st = ObAssignSecurity(
                (&raw mut state).cast(),
                core::ptr::null_mut(),
                obj.cast(),
                (&raw const EVENT_TYPE).cast(),
            );
            // Assigning with explicit SD via `SecurityDescriptor` on `state`.
            state.SecurityDescriptor = sd_ptr;
            let assign_st2 = ObAssignSecurity(
                (&raw mut state).cast(),
                core::ptr::null_mut(),
                obj.cast(),
                (&raw const EVENT_TYPE).cast(),
            );
            // Inheriting from parent SD when `state.SecurityDescriptor` is null.
            state.SecurityDescriptor = core::ptr::null_mut();
            let inherit_st = ObAssignSecurity(
                (&raw mut state).cast(),
                sd_ptr,
                child.cast(),
                (&raw const EVENT_TYPE).cast(),
            );
            if assign_st != STATUS_SUCCESS
                || assign_st2 != STATUS_SUCCESS
                || inherit_st != STATUS_SUCCESS
            {
                crate::security::exports::SeDeleteAccessState(&raw mut state);
                return Err("ObAssignSecurity failed");
            }
            let obj_sd = crate::object::security::reference(obj);
            let child_sd = crate::object::security::reference(child);
            let has_both = !obj_sd.is_null() && !child_sd.is_null();
            if !obj_sd.is_null() {
                crate::object::security::release(obj_sd);
            }
            if !child_sd.is_null() {
                crate::object::security::release(child_sd);
            }
            if !has_both {
                crate::security::exports::SeDeleteAccessState(&raw mut state);
                return Err("ObAssignSecurity did not store/inherit descriptor");
            }

            // 2. SYSTEM subject is allowed on `obj` and `child`.
            let mut status = 0i32;
            let sys_ok = ObCheckObjectAccess(
                obj.cast(),
                (&raw mut state).cast(),
                0,
                USER_MODE,
                &raw mut status,
            );
            let sys_create = ObCheckCreateObjectAccess(
                child.cast(),
                READ_RIGHT,
                (&raw mut state).cast(),
                core::ptr::null_mut(),
                0,
                USER_MODE,
                &raw mut status,
            );
            if sys_ok == 0 || sys_create == 0 {
                crate::security::exports::SeDeleteAccessState(&raw mut state);
                return Err("SYSTEM subject was denied by ObCheck*ObjectAccess");
            }

            // 3. Swap subject's primary token to ANONYMOUS_LOGON: both checks must deny!
            let orig_tok = state.SubjectSecurityContext.PrimaryToken;
            state.SubjectSecurityContext.PrimaryToken = anon_body.as_ptr().cast();
            state.RemainingDesiredAccess = READ_RIGHT;
            state.PreviouslyGrantedAccess = 0;
            status = 0;
            let anon_ok = ObCheckObjectAccess(
                obj.cast(),
                (&raw mut state).cast(),
                0,
                USER_MODE,
                &raw mut status,
            );
            let anon_st = status;
            status = 0;
            let anon_create = ObCheckCreateObjectAccess(
                child.cast(),
                READ_RIGHT,
                (&raw mut state).cast(),
                core::ptr::null_mut(),
                0,
                USER_MODE,
                &raw mut status,
            );
            let anon_create_st = status;
            state.SubjectSecurityContext.PrimaryToken = orig_tok;
            crate::security::exports::SeDeleteAccessState(&raw mut state);

            if anon_ok != 0 || anon_st != STATUS_ACCESS_DENIED {
                return Err("ObCheckObjectAccess allowed ANONYMOUS on SYSTEM-only object");
            }
            if anon_create != 0 || anon_create_st != STATUS_ACCESS_DENIED {
                return Err("ObCheckCreateObjectAccess allowed ANONYMOUS on inherited SD");
            }
            Ok(())
        }
    })();

    drop(anon_body);
    // SAFETY: release all creator references.
    unsafe {
        ObfDereferenceObject(child.cast());
        ObfDereferenceObject(obj.cast());
    }
    res
}

/// `NtFilterToken` must filter privileges (`DISABLE_MAX_PRIVILEGE`), support
/// `WRITE_RESTRICTED` with restricting SIDs while rejecting it without them,
/// and `NtSetCachedSigningLevel` must not fake success.
fn se_filter_token() -> Result<(), &'static str> {
    use crate::syscall::nt::NtFilterToken;
    use crate::syscall::nt::NtSetCachedSigningLevel;
    use crate::syscall::zw::ZwClose;
    use nk_ntabi::status::{STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_SUCCESS};

    const DISABLE_MAX_PRIVILEGE: u32 = 0x1;
    const WRITE_RESTRICTED: u32 = 0x8;
    let cur_token = nk_ntabi::ob::Handle::CURRENT_PROCESS_TOKEN;
    let mut filtered = nk_ntabi::ob::Handle::NULL;
    // SAFETY: kernel-mode call with valid local handle output.
    unsafe {
        // `WRITE_RESTRICTED` without restricting SIDs must fail with `STATUS_INVALID_PARAMETER`.
        let st_wr_empty = NtFilterToken(
            cur_token,
            WRITE_RESTRICTED,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut filtered,
        );
        if st_wr_empty != STATUS_INVALID_PARAMETER {
            if !filtered.is_null() {
                let _ = ZwClose(filtered);
            }
            return Err(
                "NtFilterToken(WRITE_RESTRICTED, null) did not fail with INVALID_PARAMETER",
            );
        }
        // `WRITE_RESTRICTED` with a restricting SID (`S-1-1-0` Everyone) must succeed.
        #[repr(C)]
        struct OneGroup {
            count: u32,
            _pad: u32,
            sid: *const u8,
            attrs: u32,
            _pad2: u32,
        }
        let world_sid = crate::lib::security::token::WORLD;
        let mut r_groups = OneGroup {
            count: 1,
            _pad: 0,
            sid: world_sid.as_ptr(),
            attrs: 0,
            _pad2: 0,
        };
        let st_wr = NtFilterToken(
            cur_token,
            WRITE_RESTRICTED,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            (&raw mut r_groups).cast(),
            &raw mut filtered,
        );
        if st_wr != STATUS_SUCCESS || filtered.is_null() {
            return Err("NtFilterToken(WRITE_RESTRICTED, WORLD) failed");
        }
        let mut wr_obj: *mut c_void = core::ptr::null_mut();
        let wr_ref = ObReferenceObjectByHandle(
            filtered,
            0,
            (&raw const crate::object::object::TOKEN_TYPE).cast(),
            KERNEL_MODE,
            &raw mut wr_obj,
            core::ptr::null_mut(),
        );
        let _ = ZwClose(filtered);
        filtered = nk_ntabi::ob::Handle::NULL;
        if wr_ref != STATUS_SUCCESS || wr_obj.is_null() {
            return Err("failed to reference write-restricted token");
        }
        let wr_ok = {
            let t = (&*wr_obj.cast::<crate::security::token::TokenBody>()).token();
            t.write_restricted && t.restricted_sids.len() == 1
        };
        ObfDereferenceObject(wr_obj);
        if !wr_ok {
            return Err("NtFilterToken(WRITE_RESTRICTED) did not set write_restricted + SID");
        }
        let st = NtFilterToken(
            cur_token,
            DISABLE_MAX_PRIVILEGE,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw mut filtered,
        );
        if st != STATUS_SUCCESS || filtered.is_null() {
            return Err("NtFilterToken(DISABLE_MAX_PRIVILEGE) failed");
        }
        let mut obj: *mut c_void = core::ptr::null_mut();
        let ref_st = ObReferenceObjectByHandle(
            filtered,
            0,
            (&raw const crate::object::object::TOKEN_TYPE).cast(),
            KERNEL_MODE,
            &raw mut obj,
            core::ptr::null_mut(),
        );
        let _ = ZwClose(filtered);
        if ref_st != STATUS_SUCCESS || obj.is_null() {
            return Err("failed to reference filtered token");
        }
        let tok = (&*obj.cast::<crate::security::token::TokenBody>()).token();
        let priv_ok = tok.privileges.len() <= 1 && tok.privileges.iter().all(|p| p.luid == 23);
        ObfDereferenceObject(obj);
        if !priv_ok {
            return Err("NtFilterToken(DISABLE_MAX_PRIVILEGE) did not strip privileges");
        }
        if NtSetCachedSigningLevel(0, 8, core::ptr::null_mut(), 0, nk_ntabi::ob::Handle::NULL)
            != STATUS_NOT_SUPPORTED
        {
            return Err("NtSetCachedSigningLevel faked success");
        }
    }
    Ok(())
}

/// Session-space mapping must fail closed with `STATUS_NOT_SUPPORTED` on
/// architectures without session page-table support (arm64).
fn mm_session_arch_capability() -> Result<(), &'static str> {
    use nk_ntabi::status::STATUS_NOT_SUPPORTED;
    if !crate::arch::session_space_supported() {
        let mut base: *mut c_void = core::ptr::null_mut();
        let mut size: usize = 0x1000;
        // SAFETY: probing arch-capability rejection before any dereference.
        let st = unsafe {
            crate::memory::exports::MmMapViewInSessionSpace(
                core::ptr::null_mut(),
                &raw mut base,
                &raw mut size,
            )
        };
        if st != STATUS_NOT_SUPPORTED || !base.is_null() {
            return Err("MmMapViewInSessionSpace did not reject unsupported architecture");
        }
    }
    Ok(())
}

static TEST_ATOM_TABLE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

/// Test Win32 callout returning `TEST_ATOM_TABLE` for callout 2.
///
/// # Safety
/// Matches the Win32k callout signature registered with `PsEstablishWin32Callouts`.
unsafe extern "C" fn test_atom_callout(
    _ctx: *mut c_void,
    callout_type: u32,
    params: *mut c_void,
) -> nk_ntabi::status::NTSTATUS {
    if callout_type == crate::process::win32::CALLOUT_GLOBAL_ATOM_TABLE && !params.is_null() {
        // SAFETY: callout 2 passes `*mut *mut c_void`.
        unsafe {
            params
                .cast::<*mut c_void>()
                .write_unaligned(TEST_ATOM_TABLE.load(Ordering::Acquire));
        }
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `NtAddAtomEx` / `NtFindAtom` must route through Win32k callout 2
/// (`CALLOUT_GLOBAL_ATOM_TABLE`) when registered, isolating atoms from the
/// fallback global table.
fn rtl_atom_win32_callout() -> Result<(), &'static str> {
    use crate::rtl::exports::{RtlCreateAtomTable, RtlDestroyAtomTable, RtlLookupAtomInAtomTable};
    use crate::syscall::nt::{NtAddAtomEx, NtDeleteAtom, NtFindAtom};
    use nk_ntabi::status::{STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS};

    let mut table: *mut c_void = core::ptr::null_mut();
    let name: [u16; 10] = [
        u16::from(b'N'),
        u16::from(b'k'),
        u16::from(b'W'),
        u16::from(b'3'),
        u16::from(b'2'),
        u16::from(b'A'),
        u16::from(b't'),
        u16::from(b'o'),
        u16::from(b'm'),
        0,
    ];
    let byte_len = 9 * 2;
    // SAFETY: local table handle and NUL-terminated UTF-16 atom name.
    unsafe {
        if RtlCreateAtomTable(37, &raw mut table) != STATUS_SUCCESS || table.is_null() {
            return Err("RtlCreateAtomTable failed");
        }
        TEST_ATOM_TABLE.store(table, Ordering::Release);
        crate::process::exports::PsEstablishWin32Callouts(test_atom_callout as *const c_void);

        let mut atom: u16 = 0;
        let add_st = NtAddAtomEx(name.as_ptr().cast(), byte_len, &raw mut atom, 0);
        let mut found_in_table: u16 = 0;
        let tbl_st = RtlLookupAtomInAtomTable(table, name.as_ptr(), &raw mut found_in_table);

        // Clear callout: the fallback table must NOT contain the atom.
        crate::process::win32::clear_for_test();
        TEST_ATOM_TABLE.store(core::ptr::null_mut(), Ordering::Release);
        let mut fallback_atom: u16 = 0;
        let fb_st = NtFindAtom(name.as_ptr().cast(), byte_len, &raw mut fallback_atom);

        // Clean up atom inside `table` and destroy `table`.
        let _ = crate::rtl::exports::RtlDeleteAtomFromAtomTable(table, atom);
        let _ = NtDeleteAtom(0);
        let _ = RtlDestroyAtomTable(table);

        if add_st != STATUS_SUCCESS || tbl_st != STATUS_SUCCESS || found_in_table != atom {
            return Err("NtAddAtomEx did not route to Win32k callout 2 atom table");
        }
        if fb_st != STATUS_OBJECT_NAME_NOT_FOUND {
            return Err("atom leaked into fallback global atom table");
        }
    }
    Ok(())
}

static WIN32_TEST_PROC_EXITS: AtomicU32 = AtomicU32::new(0);
static WIN32_TEST_COMP_DELS: AtomicU32 = AtomicU32::new(0);
static WIN32_TEST_COMP_SESS: AtomicU32 = AtomicU32::new(u32::MAX);
static WIN32_TEST_RIM_PTR: core::sync::atomic::AtomicPtr<c_void> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
static WIN32_TEST_RIM_CLOSED: AtomicU32 = AtomicU32::new(0);
static WIN32_TEST_RIM_REF_OK: AtomicU32 = AtomicU32::new(0);

/// Test Win32 callout observing `CALLOUT_PROCESS(initialize = 0)`,
/// `composition::delete` (`0x15`) session context, and `raw_input::close`
/// (`0x1D`) teardown ordering.
///
/// # Safety
/// Matches the Win32k callout signature registered with `PsEstablishWin32Callouts`.
unsafe extern "C" fn test_win32_lifetime_callout(
    _ctx: *mut c_void,
    callout_type: u32,
    params: *mut c_void,
) -> nk_ntabi::status::NTSTATUS {
    if callout_type == crate::process::win32::CALLOUT_PROCESS && !params.is_null() {
        // SAFETY: `CALLOUT_PROCESS` passes `Win32ProcessCalloutParams`.
        let p = unsafe { &*params.cast::<crate::process::win32::Win32ProcessCalloutParams>() };
        if p.initialize == 0 {
            WIN32_TEST_PROC_EXITS.fetch_add(1, Ordering::AcqRel);
            let rim = WIN32_TEST_RIM_PTR.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !rim.is_null() && WIN32_TEST_RIM_CLOSED.load(Ordering::Acquire) == 0 {
                // SAFETY: `rim` is held open by the exiting process's handle table
                // because `win32::on_process_exit` runs before `close_all_handles`.
                let st = unsafe {
                    crate::object::exports::ObReferenceObjectByPointer(
                        rim,
                        0,
                        crate::object::object::ExRawInputManagerObjectType.value(),
                        nk_ntabi::io::KERNEL_MODE,
                    )
                };
                if st == nk_ntabi::status::STATUS_SUCCESS {
                    // SAFETY: balances `ObReferenceObjectByPointer` above.
                    unsafe { crate::object::exports::ObfDereferenceObject(rim) };
                    WIN32_TEST_RIM_REF_OK.store(1, Ordering::Release);
                }
            }
        }
    } else if callout_type == 0x15 {
        let sid = crate::process::session::current_session_id().unwrap_or(u32::MAX - 1);
        WIN32_TEST_COMP_SESS.store(sid, Ordering::Release);
        WIN32_TEST_COMP_DELS.fetch_add(1, Ordering::AcqRel);
    } else if callout_type == 0x1D {
        WIN32_TEST_RIM_CLOSED.fetch_add(1, Ordering::AcqRel);
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// Win32 process-exit callout must fire at most once (never re-invoked from
/// `process::deleted` when `PointerCount == 0`), and deferred deletion of a
/// session-created Win32 OB object (`ObDereferenceObjectDeferDelete`) must
/// re-attach to the creating session before dispatching its delete callout.
fn win32_lifetime_hardening() -> Result<(), &'static str> {
    use crate::object::exports::{ObCreateObject, ObDereferenceObjectDeferDelete};
    use crate::object::object::ExCompositionObjectType;
    use crate::process::exports::PsSetProcessWin32Process;
    use crate::process::{process, session, win32};
    use nk_ntabi::io::KERNEL_MODE;
    use nk_ntabi::status::STATUS_SUCCESS;

    const TEST_SID: u32 = 42;
    WIN32_TEST_PROC_EXITS.store(0, Ordering::Release);
    WIN32_TEST_COMP_DELS.store(0, Ordering::Release);
    WIN32_TEST_COMP_SESS.store(u32::MAX, Ordering::Release);
    WIN32_TEST_RIM_PTR.store(core::ptr::null_mut(), Ordering::Release);
    WIN32_TEST_RIM_CLOSED.store(0, Ordering::Release);
    WIN32_TEST_RIM_REF_OK.store(0, Ordering::Release);

    let proc_ref = process::create_minimal(b"w32life.exe", process::system_ref(), false)
        .map_err(|_| "failed to create test process")?;
    if session::set_process_session(&proc_ref, TEST_SID) != STATUS_SUCCESS {
        return Err("set_process_session failed");
    }

    // SAFETY: `test_win32_lifetime_callout` matches the Win32 callout ABI.
    unsafe {
        crate::process::exports::PsEstablishWin32Callouts(
            test_win32_lifetime_callout as *const c_void,
        );
    }

    // 1. Create a `Composition` object inside `TEST_SID`, then defer-delete it
    //    from System context so `DEFERRED_WORK` runs `composition::delete`.
    let mut comp: *mut c_void = core::ptr::null_mut();
    let create_st = process::with_attached_process(&proc_ref, |_| {
        // SAFETY: valid kernel-mode `ObCreateObject` for `ExCompositionObjectType`.
        unsafe {
            ObCreateObject(
                KERNEL_MODE,
                ExCompositionObjectType.value(),
                core::ptr::null(),
                KERNEL_MODE,
                core::ptr::null_mut(),
                24,
                0,
                0,
                &raw mut comp,
            )
        }
    });
    if create_st != STATUS_SUCCESS || comp.is_null() {
        win32::clear_for_test();
        return Err("ObCreateObject(Composition) failed");
    }
    // SAFETY: drops the sole creation reference via `DEFERRED_WORK`.
    unsafe { ObDereferenceObjectDeferDelete(comp) };
    for _ in 0..500 {
        if WIN32_TEST_COMP_DELS.load(Ordering::Acquire) != 0 {
            break;
        }
        // SAFETY: 1 ms relative sleep waiting for `DEFERRED_WORK`.
        unsafe { crate::kcore::wait::wait(None, Some(-10_000)) };
    }
    // Let `object::delete` finish `pool::free` after `delete_procedure` returns.
    // SAFETY: 10 ms relative sleep.
    unsafe { crate::kcore::wait::wait(None, Some(-100_000)) };

    // 2. `win32::on_process_exit` must release an abandoned `WIN32_STATE_INITING`
    //    claim owned by the current thread (no spin/deadlock) and fire once
    //    even if `Win32Process` stays non-null across duplicate calls + `deleted`.
    let dummy = 0xDEAD_BEEFusize as *mut c_void;
    // SAFETY: `proc_ref` is a live `Process`.
    let set_st =
        unsafe { PsSetProcessWin32Process(proc_ref.as_ptr().cast(), dummy, core::ptr::null_mut()) };
    if set_st != STATUS_SUCCESS {
        win32::clear_for_test();
        return Err("PsSetProcessWin32Process failed");
    }
    proc_ref.win32_init_owner().store(
        crate::kcore::pcr::current_thread().cast(),
        Ordering::Release,
    );
    proc_ref.win32_callout_state().store(1, Ordering::Release);
    win32::on_process_exit(&proc_ref);
    win32::on_process_exit(&proc_ref);
    drop(proc_ref);

    // 3. `finalize_process_exit` must invoke `win32::on_process_exit` BEFORE
    //    `close_all_handles` so `RawInputManager` handles owned by the exiting
    //    process keep `PointerCount >= 1` while `CALLOUT_PROCESS(0)` runs
    //    (`dwm.exe` 0x18 regression).
    let proc2 = process::create_minimal(b"w32rim.exe", process::system_ref(), false)
        .map_err(|_| "failed to create rim test process")?;
    let _ = session::set_process_session(&proc2, TEST_SID);
    // SAFETY: `proc2` is a live `Process`.
    let set2 =
        unsafe { PsSetProcessWin32Process(proc2.as_ptr().cast(), dummy, core::ptr::null_mut()) };
    if set2 != STATUS_SUCCESS {
        win32::clear_for_test();
        return Err("PsSetProcessWin32Process(proc2) failed");
    }
    let mut rim: *mut c_void = core::ptr::null_mut();
    let mut rim_handle = nk_ntabi::ob::Handle::NULL;
    let rim_st = process::with_attached_process(&proc2, |_| {
        // SAFETY: valid kernel-mode `ObCreateObject` for `ExRawInputManagerObjectType`.
        let st = unsafe {
            ObCreateObject(
                KERNEL_MODE,
                crate::object::object::ExRawInputManagerObjectType.value(),
                core::ptr::null(),
                KERNEL_MODE,
                core::ptr::null_mut(),
                24,
                0,
                0,
                &raw mut rim,
            )
        };
        if st != STATUS_SUCCESS {
            return st;
        }
        // SAFETY: `rim` is a live `RawInputManager` object; opens a user handle in `proc2`.
        let open_st = unsafe {
            crate::object::exports::ObOpenObjectByPointer(
                rim,
                0,
                core::ptr::null_mut(),
                0x000F_0003,
                crate::object::object::ExRawInputManagerObjectType.value(),
                KERNEL_MODE,
                &raw mut rim_handle,
            )
        };
        // Drop the creator reference so only `proc2`'s handle keeps `PointerCount == 1`.
        // SAFETY: `rim` has a valid creation reference.
        unsafe { crate::object::exports::ObfDereferenceObject(rim) };
        open_st
    });
    if rim_st != STATUS_SUCCESS || rim.is_null() || rim_handle.is_null() {
        win32::clear_for_test();
        return Err("RawInputManager handle setup failed");
    }
    WIN32_TEST_RIM_PTR.store(rim, Ordering::Release);
    crate::process::user::mark_process_terminated(&proc2, STATUS_SUCCESS);
    drop(proc2);
    win32::clear_for_test();

    if WIN32_TEST_COMP_DELS.load(Ordering::Acquire) != 1 {
        return Err("deferred Composition delete callout did not run once");
    }
    if WIN32_TEST_COMP_SESS.load(Ordering::Acquire) != TEST_SID {
        return Err("deferred Composition delete callout did not attach to creating session");
    }
    if WIN32_TEST_PROC_EXITS.load(Ordering::Acquire) != 2 {
        return Err("win32::on_process_exit fired unexpected count across exit + deleted");
    }
    if WIN32_TEST_RIM_REF_OK.load(Ordering::Acquire) != 1
        || WIN32_TEST_RIM_CLOSED.load(Ordering::Acquire) != 1
    {
        return Err(
            "CALLOUT_PROCESS(0) did not run before RawInputManager handle close (0x18 regression)",
        );
    }
    Ok(())
}

/// `PARTITION_TYPE` and `WMI_GUID_TYPE` must each occupy a distinct registered
/// slot in `ob::object::TYPES` so `type_of` resolves them accurately instead of
/// aliasing `RESERVE_OBJECT_TYPE`.
fn ob_partition_type() -> Result<(), &'static str> {
    use crate::io::wmi::WmiGuidBlock;
    use crate::object::object::{
        self, PARTITION_TYPE, PartitionBody, RESERVE_OBJECT_TYPE, WMI_GUID_TYPE,
    };
    let part = object::create_in_place(object::InitValue(PartitionBody::zeroed()))
        .ok_or("create partition failed")?;
    let wmi = WmiGuidBlock::create([0; 16]).ok_or("create wmi guid failed")?;
    // SAFETY: both `part` and `wmi` are live objects owned by `ObRef`.
    let (part_ty, wmi_ty) = unsafe {
        (
            object::type_of(part.as_ptr().cast()),
            object::type_of(wmi.as_ptr().cast()),
        )
    };
    if !core::ptr::eq(part_ty, &raw const PARTITION_TYPE)
        || core::ptr::eq(part_ty, &raw const RESERVE_OBJECT_TYPE)
    {
        return Err("PARTITION_TYPE did not round-trip through ob::object::type_of");
    }
    if !core::ptr::eq(wmi_ty, &raw const WMI_GUID_TYPE)
        || core::ptr::eq(wmi_ty, &raw const PARTITION_TYPE)
    {
        return Err("WMI_GUID_TYPE did not round-trip through ob::object::type_of");
    }
    Ok(())
}

/// `ObWaitForMultipleObjects` as `win32kfull.sys` calls it for
/// `MsgWaitForMultipleObjectsEx`: seven parameters `(Count, Handles,
/// AccessMode, WaitType, WaitMode, Alertable, Timeout)`, the two modes and
/// `Alertable` one byte each in registers and stack slots whose other bits
/// are whatever the caller left there.
///
/// `AccessMode` is the mode the handles are looked up in: user mode needs
/// `SYNCHRONIZE` on each and takes no kernel handle, kernel mode takes
/// either, whatever the thread's previous mode.
fn ob_wait_multiple_abi() -> Result<(), &'static str> {
    use crate::object::object::EVENT_TYPE;
    use nk_ntabi::ob::Handle;
    use nk_ntabi::status::{NTSTATUS, STATUS_ACCESS_DENIED, STATUS_SUCCESS, STATUS_TIMEOUT};
    type Wait =
        unsafe extern "C" fn(u32, *const Handle, u64, u32, u64, u64, *const i64) -> NTSTATUS;
    /// What a caller leaves above a byte it passes.
    const LEFT: u64 = 0xFFFF_8000_994B_1000;
    const KERNEL: u64 = LEFT;
    const USER: u64 = LEFT | 1;
    const WAIT_ANY: u32 = 1;
    let export = crate::export::resolve(b"ntoskrnl.exe", b"ObWaitForMultipleObjects")
        .ok_or("ObWaitForMultipleObjects is not exported")?;
    // SAFETY: the export's address, with the parameters `win32kfull.sys` passes.
    let wait = unsafe { core::mem::transmute::<u64, Wait>(export) };

    // An event with handles to it: `kernel` chooses the kernel handle
    // table, `access` is what the handle grants.
    let event = |signaled: bool, access: u32, kernel: bool| -> Result<u64, &'static str> {
        let ev = crate::object::object::create(&EVENT_TYPE, size_of::<KEVENT>())
            .ok_or("create event failed")?;
        // SAFETY: `ev` is a newly created `KEVENT`.
        unsafe { wait::init_event_raw(ev.cast(), crate::kcore::EventKind::Notification, signaled) };
        // SAFETY: `ev` is a live `KEVENT` object.
        let opened = unsafe {
            handle::open_with(
                ev,
                access,
                crate::lib::object::handles::Attributes::default(),
                kernel,
            )
        };
        // SAFETY: the handle owns its own reference; this drops the creator's.
        unsafe { crate::object::object::dereference(ev) };
        opened.map_err(|_| "open handle failed")
    };
    let all = 0x001F_0003;
    let set = event(true, all, false)?;
    let clear = event(false, all, false)?;
    let no_synchronize = event(true, 0x0002, false)?;
    let kernel_handle = event(true, all, true)?;
    let soon: i64 = -10_000;
    let one = |handle: u64, access: u64, alertable: u64, timeout: *const i64| {
        let handles = [Handle::from_u64(handle)];
        // SAFETY: one handle on this stack; the timeout is null or on the caller's.
        unsafe {
            wait(
                1,
                handles.as_ptr(),
                access,
                WAIT_ANY,
                USER,
                alertable,
                timeout,
            )
        }
    };
    // SAFETY: restored below, whatever the waits answer.
    let previous = unsafe {
        crate::kcore::thread::set_previous_mode(crate::syscall::capture::PreviousMode::User)
    };
    let results = [
        one(set, USER, LEFT, core::ptr::null()),
        one(set, USER, LEFT | 1, core::ptr::null()),
        one(clear, USER, LEFT, &raw const soon),
        one(no_synchronize, USER, LEFT, core::ptr::null()),
        one(no_synchronize, KERNEL, LEFT, core::ptr::null()),
        one(kernel_handle, KERNEL, LEFT, core::ptr::null()),
        one(kernel_handle, USER, LEFT, &raw const soon),
    ];
    // SAFETY: the mode this test was entered in.
    unsafe { crate::kcore::thread::set_previous_mode(previous) };
    for made in [set, clear, no_synchronize, kernel_handle] {
        let _ = handle::close(made);
    }
    if results[..2] != [STATUS_SUCCESS; 2] {
        return Err("a signaled event did not end the wait, alertable or not");
    }
    if results[2] != STATUS_TIMEOUT {
        return Err("the seventh parameter was not taken for the time limit");
    }
    if results[3] != STATUS_ACCESS_DENIED || results[4] != STATUS_SUCCESS {
        return Err("SYNCHRONIZE was not asked of a user-mode handle, and only of one");
    }
    if results[5] != STATUS_SUCCESS || results[6] >= 0 {
        return Err("a kernel handle was not taken in kernel mode, and only there");
    }
    Ok(())
}

static FAST_IOCTL_CALLED: AtomicBool = AtomicBool::new(false);
static MM_CREATE_SECTION_MODE: core::sync::atomic::AtomicI8 = core::sync::atomic::AtomicI8::new(-1);

/// # Safety
/// Matches `PDRIVER_DISPATCH`.
unsafe extern "C" fn review_query_info_mode(
    _dev: *mut DEVICE_OBJECT,
    irp: *mut nk_ntabi::io::IRP,
) -> nk_ntabi::status::NTSTATUS {
    MM_CREATE_SECTION_MODE.store(
        crate::kcore::thread::previous_mode().as_i8(),
        Ordering::Release,
    );
    // SAFETY: `irp` is a live IRP dispatched to this test driver.
    unsafe {
        (*irp).IoStatus.Status = nk_ntabi::status::STATUS_ACCESS_DENIED;
        (*irp).IoStatus.Information = 0;
        crate::io::exports::IofCompleteRequest(irp, 0);
    }
    nk_ntabi::status::STATUS_ACCESS_DENIED
}

/// # Safety
/// Matches `FAST_IO_DEVICE_CONTROL_ROUTINE`.
unsafe extern "C" fn review_fast_ioctl(
    _file: *mut nk_ntabi::io::FILE_OBJECT,
    _wait: u8,
    _in_buf: *mut c_void,
    _in_len: u32,
    _out_buf: *mut c_void,
    _out_len: u32,
    _code: u32,
    iosb: *mut nk_ntabi::io::IO_STATUS_BLOCK,
    _device: *mut DEVICE_OBJECT,
) -> u8 {
    FAST_IOCTL_CALLED.store(true, Ordering::Release);
    if !iosb.is_null() {
        // SAFETY: `iosb` is a live caller-owned `IO_STATUS_BLOCK`.
        unsafe {
            (*iosb).Status = nk_ntabi::status::STATUS_SUCCESS;
            (*iosb).Information = 42;
        }
    }
    1
}

/// # Safety
/// Matches `PDRIVER_DISPATCH`.
unsafe extern "C" fn review_create_close(
    _dev: *mut DEVICE_OBJECT,
    irp: *mut nk_ntabi::io::IRP,
) -> nk_ntabi::status::NTSTATUS {
    // SAFETY: `irp` is a live IRP dispatched to this test driver.
    unsafe {
        (*irp).IoStatus.Status = nk_ntabi::status::STATUS_SUCCESS;
        (*irp).IoStatus.Information = 0;
        crate::io::exports::IofCompleteRequest(irp, 0);
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `try_fast_device_control` must probe user-mode buffers for non-`METHOD_NEITHER`
/// IOCTLs BEFORE calling a driver's `FastIoDeviceControl`, rejecting kernel-space
/// addresses with `STATUS_ACCESS_VIOLATION`.
fn io_fast_ioctl_user_probe() -> Result<(), &'static str> {
    use crate::io::file::{self, Buffer};
    use nk_ntabi::io::{
        DO_DEVICE_INITIALIZING, FAST_IO_DEVICE_CONTROL, FAST_IO_DISPATCH, IRP_MJ_CLEANUP,
        IRP_MJ_CLOSE, IRP_MJ_CREATE,
    };
    use nk_ntabi::status::STATUS_SUCCESS;

    const METHOD_BUFFERED_IOCTL: u32 = 0x0022_0000; // FILE_DEVICE_UNKNOWN, METHOD_BUFFERED, FILE_ANY_ACCESS
    let drv_size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let driver = pool::alloc_zeroed(drv_size, u32::from_le_bytes(*b"Test")).cast::<DRIVER_OBJECT>();
    if driver.is_null() {
        return Err("no memory for test driver");
    }
    let mut fast = FAST_IO_DISPATCH {
        SizeOfFastIoDispatch: size_of::<FAST_IO_DISPATCH>() as u32,
        Routines: [core::ptr::null_mut(); 27],
    };
    fast.Routines[FAST_IO_DEVICE_CONTROL] = review_fast_ioctl as *mut c_void;

    let mut device: *mut DEVICE_OBJECT = core::ptr::null_mut();
    let name_u16: alloc::vec::Vec<u16> = "\\Device\\NkReviewFastIoctl".encode_utf16().collect();
    let name = nk_ntabi::io::UNICODE_STRING {
        Length: (name_u16.len() * 2) as u16,
        MaximumLength: (name_u16.len() * 2) as u16,
        Buffer: name_u16.as_ptr().cast_mut(),
    };
    let verdict = (|| -> Result<(), &'static str> {
        // SAFETY: `driver` and `fast` live for the duration of this test.
        unsafe {
            (*driver).MajorFunction[IRP_MJ_CREATE as usize] =
                crate::kcore::seh::DriverFn::some(review_create_close);
            (*driver).MajorFunction[IRP_MJ_CLEANUP as usize] =
                crate::kcore::seh::DriverFn::some(review_create_close);
            (*driver).MajorFunction[IRP_MJ_CLOSE as usize] =
                crate::kcore::seh::DriverFn::some(review_create_close);
            (*driver).MajorFunction[nk_ntabi::io::IRP_MJ_QUERY_INFORMATION as usize] =
                crate::kcore::seh::DriverFn::some(review_query_info_mode);
            (*driver).FastIoDispatch = (&raw mut fast).cast();
            if IoCreateDevice(driver, 0, &raw const name, 0x22, 0, 0, &raw mut device)
                != STATUS_SUCCESS
            {
                return Err("IoCreateDevice failed");
            }
            (*device)
                .Flags
                .fetch_and(!DO_DEVICE_INITIALIZING, Ordering::AcqRel);
        }
        let user_rq = crate::syscall::capture::Requestor::user();
        let (fh, _) = file::open_for(
            &file::OpenRequest {
                name: "\\Device\\NkReviewFastIoctl",
                root: None,
                desired_access: 0x0012_019F,
                share_access: 7,
                create_options: 0,
                disposition: 1,
                kind: file::Kind::File,
            },
            &user_rq,
        )
        .map_err(|_| "file::open_for failed")?;

        let (fref, _) =
            file::reference_file_for_io(fh, &user_rq, file::control_needs(METHOD_BUFFERED_IOCTL))
                .map_err(|_| "reference_file_for_io failed")?;
        let before_fast = pool::usage_excluding_workers().blocks;
        let mut kbuf = [0u8; 16];
        FAST_IOCTL_CALLED.store(false, Ordering::Release);
        // SAFETY: probing user-mode rejection of a kernel buffer address.
        let user_res = unsafe {
            file::try_fast_device_control(
                fref.clone(),
                METHOD_BUFFERED_IOCTL,
                Buffer::NONE,
                Buffer::from_raw(kbuf.as_mut_ptr(), kbuf.len()),
                None,
                0,
                0,
                0,
                &user_rq,
            )
        };
        let called_on_user_err = FAST_IOCTL_CALLED.load(Ordering::Acquire);

        // Now verify `KERNEL_MODE` reaches `FastIoDeviceControl` and returns `Information = 42`.
        // SAFETY: kernel-mode call with valid local buffer.
        let kern_res = unsafe {
            file::try_fast_device_control(
                fref.clone(),
                METHOD_BUFFERED_IOCTL,
                Buffer::NONE,
                Buffer::from_raw(kbuf.as_mut_ptr(), kbuf.len()),
                None,
                0,
                0,
                0,
                &crate::syscall::capture::Requestor::kernel(),
            )
        };
        // Verify `MmCreateSection` switches `KTHREAD.PreviousMode` to `KernelMode`
        // before calling down into filesystem/filter callbacks (both handle and object paths).
        let check_sec_mode =
            |fh_arg: nk_ntabi::ob::Handle, fo_arg: *mut nk_ntabi::io::FILE_OBJECT| -> i8 {
                let mut sec_obj: *mut crate::memory::section::Section = core::ptr::null_mut();
                MM_CREATE_SECTION_MODE.store(-1, Ordering::Release);
                // SAFETY: temporarily flip `PreviousMode` to `USER_MODE` around `MmCreateSection`.
                unsafe {
                    let prev = crate::kcore::thread::set_previous_mode(
                        crate::syscall::capture::PreviousMode::User,
                    );
                    let _ = crate::memory::exports::MmCreateSection(
                        &raw mut sec_obj,
                        0x000F_001F,
                        core::ptr::null(),
                        core::ptr::null(),
                        0x02,        // PAGE_READONLY
                        0x0800_0000, // SEC_COMMIT
                        fh_arg,
                        fo_arg,
                    );
                    crate::kcore::thread::set_previous_mode(prev);
                }
                MM_CREATE_SECTION_MODE.load(Ordering::Acquire)
            };
        let mode_by_handle =
            check_sec_mode(nk_ntabi::ob::Handle::from_u64(fh), core::ptr::null_mut());
        let mode_by_obj = check_sec_mode(nk_ntabi::ob::Handle::NULL, fref.as_ptr());
        drop(fref);
        let called_on_kern = FAST_IOCTL_CALLED.load(Ordering::Acquire);
        let fast_leaked = pool::usage_excluding_workers().blocks != before_fast;
        let _ = handle::close_for(fh, &crate::syscall::capture::Requestor::user());

        if mode_by_handle != nk_ntabi::io::KERNEL_MODE {
            return Err("MmCreateSection(file_handle) did not switch PreviousMode to KernelMode");
        }
        if mode_by_obj != nk_ntabi::io::KERNEL_MODE {
            return Err("MmCreateSection(file_object) did not switch PreviousMode to KernelMode");
        }

        if !matches!(user_res, Err(st) if st.as_raw() == STATUS_ACCESS_VIOLATION as i32)
            || called_on_user_err
        {
            return Err(
                "USER_MODE FastIoDeviceControl did not reject kernel buffer before dispatch",
            );
        }
        match kern_res {
            Ok(Ok(res))
                if called_on_kern && res.status == STATUS_SUCCESS && res.information == 42 => {}
            _ => return Err("KERNEL_MODE FastIoDeviceControl did not dispatch cleanly"),
        }
        if fast_leaked {
            return Err("try_fast_device_control leaked pool blocks");
        }
        Ok(())
    })();

    if !device.is_null() {
        // SAFETY: `device` was created above and its handle is closed.
        unsafe { IoDeleteDevice(device) };
    }
    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { pool::free(driver.cast()) }.ok();
    verdict
}

static THREAD_IRP_CANCELLED: AtomicBool = AtomicBool::new(false);

/// # Safety
/// Matches `PDRIVER_CANCEL`.
unsafe extern "C" fn review_thread_irp_cancel(
    _dev: *mut DEVICE_OBJECT,
    irp: *mut nk_ntabi::io::IRP,
) {
    // SAFETY: `irp` is pinned by `cancel_thread_irps`'s `live_refs` pin; freeing
    // it inside the cancel routine exercises the UAF window fixed by `live_refs`.
    unsafe {
        crate::io::exports::IoReleaseCancelSpinLock((*irp).CancelIrql);
        THREAD_IRP_CANCELLED.store(true, Ordering::Release);
        crate::io::exports::IoFreeIrp(irp);
    }
}

/// `cancel_thread_irps` must pin each queued IRP via `live_refs` across
/// `IoCancelIrp` so a cancel routine that frees the IRP does not trigger UAF
/// or leak pool blocks.
fn io_thread_irp_cancel_pin() -> Result<(), &'static str> {
    let before = pool::usage_excluding_workers().blocks;
    THREAD_IRP_CANCELLED.store(false, Ordering::Release);
    // SAFETY: allocate a single-stack IRP, enroll it on the current thread, and cancel it.
    unsafe {
        let irp = crate::io::exports::IoAllocateIrp(1, 0);
        if irp.is_null() {
            return Err("IoAllocateIrp failed");
        }
        (*irp).Thread = thread::CurrentThread::current().ptr().cast();
        (*irp)
            .CancelRoutine
            .store(review_thread_irp_cancel as *mut c_void, Ordering::Release);
        crate::io::exports::IoQueueThreadIrp(irp);
        crate::io::irp::cancel_thread_irps(thread::CurrentThread::current().ptr().cast());
    }
    if !THREAD_IRP_CANCELLED.load(Ordering::Acquire) {
        return Err("cancel_thread_irps did not invoke queued IRP cancel routine");
    }
    if pool::usage_excluding_workers().blocks != before {
        return Err("io.thread-irp.cancel-pin leaked pool blocks");
    }
    Ok(())
}

const REVIEW_WMI_GUID_BYTES: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x10,
];
const REVIEW_WMI_PAYLOAD: [u8; 8] = *b"NkWmiOk!";
static REVIEW_WMI_ENABLES: AtomicU32 = AtomicU32::new(0);
static REVIEW_WMI_DISABLES: AtomicU32 = AtomicU32::new(0);

/// # Safety
/// Matches `PDRIVER_DISPATCH` for `IRP_MJ_SYSTEM_CONTROL`.
unsafe extern "C" fn review_wmi_sysctrl(
    dev: *mut DEVICE_OBJECT,
    irp: *mut nk_ntabi::io::IRP,
) -> nk_ntabi::status::NTSTATUS {
    use nk_ntabi::status::{STATUS_INVALID_DEVICE_REQUEST, STATUS_SUCCESS};
    const IRP_MN_QUERY_ALL_DATA: u8 = 0;
    const IRP_MN_QUERY_SINGLE_INSTANCE: u8 = 1;
    const IRP_MN_ENABLE_EVENTS: u8 = 4;
    const IRP_MN_DISABLE_EVENTS: u8 = 5;
    const IRP_MN_REGINFO: u8 = 8;
    const IRP_MN_REGINFO_EX: u8 = 11;

    // SAFETY: `irp` has a valid current stack location.
    unsafe {
        let loc = (*irp).CurrentStackLocation;
        let minor = (*loc).MinorFunction;
        let buf_size = (*loc).Parameters[2] as usize;
        let buf = (*loc).Parameters[3] as *mut u8;
        let (st, info) = match minor {
            IRP_MN_REGINFO | IRP_MN_REGINFO_EX => {
                // One WMIREGINFOW (0x18) + one WMIREGGUIDW (0x20) = 0x38 bytes.
                if buf.is_null() || buf_size < 0x38 {
                    (nk_ntabi::status::STATUS_BUFFER_TOO_SMALL, 4)
                } else {
                    buf.write_bytes(0, 0x38);
                    buf.cast::<u32>().write_unaligned(0x38); // BufferSize
                    buf.add(16).cast::<u32>().write_unaligned(1); // GuidCount
                    let entry = buf.add(0x18);
                    core::ptr::copy_nonoverlapping(REVIEW_WMI_GUID_BYTES.as_ptr(), entry, 16);
                    entry.add(16).cast::<u32>().write_unaligned(0); // Flags (no PDO ref)
                    entry.add(20).cast::<u32>().write_unaligned(1); // InstanceCount
                    (STATUS_SUCCESS, 0x38usize)
                }
            }
            IRP_MN_QUERY_ALL_DATA => {
                let off = 0x48usize;
                let total = off + REVIEW_WMI_PAYLOAD.len();
                if buf.is_null() || buf_size < total {
                    (nk_ntabi::status::STATUS_BUFFER_TOO_SMALL, 4)
                } else {
                    buf.cast::<u32>().write_unaligned(total as u32);
                    buf.add(0x30).cast::<u32>().write_unaligned(off as u32);
                    buf.add(0x34).cast::<u32>().write_unaligned(1); // InstanceCount
                    buf.add(0x38)
                        .cast::<u32>()
                        .write_unaligned(REVIEW_WMI_PAYLOAD.len() as u32);
                    core::ptr::copy_nonoverlapping(
                        REVIEW_WMI_PAYLOAD.as_ptr(),
                        buf.add(off),
                        REVIEW_WMI_PAYLOAD.len(),
                    );
                    (STATUS_SUCCESS, total)
                }
            }
            IRP_MN_QUERY_SINGLE_INSTANCE => {
                let data_off = buf.add(0x38).cast::<u32>().read_unaligned() as usize;
                let total = data_off + REVIEW_WMI_PAYLOAD.len();
                if buf.is_null() || buf_size < total {
                    (nk_ntabi::status::STATUS_BUFFER_TOO_SMALL, 4)
                } else {
                    buf.cast::<u32>().write_unaligned(total as u32);
                    buf.add(0x3C)
                        .cast::<u32>()
                        .write_unaligned(REVIEW_WMI_PAYLOAD.len() as u32);
                    core::ptr::copy_nonoverlapping(
                        REVIEW_WMI_PAYLOAD.as_ptr(),
                        buf.add(data_off),
                        REVIEW_WMI_PAYLOAD.len(),
                    );
                    (STATUS_SUCCESS, total)
                }
            }
            IRP_MN_ENABLE_EVENTS => {
                REVIEW_WMI_ENABLES.fetch_add(1, Ordering::AcqRel);
                (STATUS_SUCCESS, 0)
            }
            IRP_MN_DISABLE_EVENTS => {
                REVIEW_WMI_DISABLES.fetch_add(1, Ordering::AcqRel);
                (STATUS_SUCCESS, 0)
            }
            _ => {
                let _ = dev;
                (STATUS_INVALID_DEVICE_REQUEST, 0)
            }
        };
        (*irp).IoStatus.Status = st;
        (*irp).IoStatus.Information = info;
        crate::io::exports::IofCompleteRequest(irp, 0);
        st
    }
}

/// Verify `\??\WMIDataDevice` `IOCTL_WMI_QUERY_ALL_DATA` (`0x224000`) and
/// `WmiGuid` wait/WCP semantics against the live `REVIEW_WMI_GUID_BYTES`
/// provider registered by [`io_wmi_query_block`].
fn verify_wmi_data_device_query_and_wait() -> Result<(), &'static str> {
    use alloc::vec::Vec;
    use nk_ntabi::io::{IO_STATUS_BLOCK, UNICODE_STRING};
    use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
    use nk_ntabi::status::{
        NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE,
        STATUS_SUCCESS, STATUS_TIMEOUT, STATUS_UNSUCCESSFUL,
    };

    const IOCTL_WMI_QUERY_ALL_DATA: u32 = 0x0022_4000;
    const IOCTL_WMI_OPEN_GUID_FOR_QUERYSET: u32 = 0x0022_413C;
    const IOCTL_WMI_OPEN_GUID_FOR_EVENTS: u32 = 0x0022_4140;

    let dev_u16: Vec<u16> = "\\??\\WMIDataDevice".encode_utf16().collect();
    let mut dev_us = UNICODE_STRING {
        Length: (dev_u16.len() * 2) as u16,
        MaximumLength: (dev_u16.len() * 2) as u16,
        Buffer: dev_u16.as_ptr().cast_mut(),
    };
    let mut dev_oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &raw mut dev_us,
        Attributes: 0x40,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut dev_h = Handle::NULL;
    let mut iosb = IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    // SAFETY: kernel-mode `NtOpenFile` on `\??\WMIDataDevice` with stack buffers.
    let st_open = unsafe {
        crate::syscall::nt::NtOpenFile(
            &raw mut dev_h,
            0xC010_0000,
            &raw mut dev_oa,
            &raw mut iosb,
            7,
            0x20,
        )
    };
    if st_open != STATUS_SUCCESS {
        return Err("NtOpenFile(\\??\\WMIDataDevice) failed in review WMI test");
    }

    // Format `REVIEW_WMI_GUID_BYTES` as `\WmiGuid\xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
    let g = REVIEW_WMI_GUID_BYTES;
    let guid_name = alloc::format!(
        "\\WmiGuid\\{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15],
    );
    let guid_u16: Vec<u16> = guid_name.encode_utf16().collect();
    let mut guid_us = UNICODE_STRING {
        Length: (guid_u16.len() * 2) as u16,
        MaximumLength: (guid_u16.len() * 2) as u16,
        Buffer: guid_u16.as_ptr().cast_mut(),
    };
    let guid_oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &raw mut guid_us,
        Attributes: 0x40,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };

    let open_guid = |ioctl: u32, access: u32| -> Result<Handle, NTSTATUS> {
        let mut blk = [guid_oa_addr(&guid_oa), u64::from(access), 0u64];
        let mut io = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        // SAFETY: stack buffers live across synchronous `NtDeviceIoControlFile`.
        let st = unsafe {
            crate::syscall::nt::NtDeviceIoControlFile(
                dev_h,
                Handle::NULL,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut io,
                ioctl,
                blk.as_mut_ptr().cast(),
                24,
                blk.as_mut_ptr().cast(),
                24,
            )
        };
        if st == STATUS_SUCCESS {
            Ok(Handle::from_u64(blk[2]))
        } else {
            Err(st)
        }
    };
    fn guid_oa_addr(oa: &OBJECT_ATTRIBUTES) -> u64 {
        core::ptr::from_ref(oa).addr() as u64
    }

    let h_query = open_guid(IOCTL_WMI_OPEN_GUID_FOR_QUERYSET, 0x0000_0001)
        .map_err(|_| "IOCTL_WMI_OPEN_GUID_FOR_QUERYSET failed for registered test GUID")?;
    let h_evt_nosync = open_guid(IOCTL_WMI_OPEN_GUID_FOR_EVENTS, 0x0000_0004)
        .map_err(|_| "IOCTL_WMI_OPEN_GUID_FOR_EVENTS(0x4) failed")?;
    let h_evt_sync = open_guid(IOCTL_WMI_OPEN_GUID_FOR_EVENTS, 0x0010_0004)
        .map_err(|_| "IOCTL_WMI_OPEN_GUID_FOR_EVENTS(0x100004) failed")?;

    let result = (|| -> Result<(), &'static str> {
        // 1) Waitable WmiGuid semantics (`NtWaitForSingleObject` & WCP).
        let mut zero_timeout = 0i64;
        // SAFETY: valid handle and stack timeout.
        let st_wait_sync = unsafe {
            crate::syscall::nt::NtWaitForSingleObject(h_evt_sync, 0, &raw mut zero_timeout)
        };
        if st_wait_sync != STATUS_TIMEOUT {
            return Err(
                "NtWaitForSingleObject(WmiGuid, SYNCHRONIZE, 0) did not return STATUS_TIMEOUT",
            );
        }
        let mut iocp = Handle::NULL;
        let mut wcp = Handle::NULL;
        // SAFETY: stack handles.
        let st_iocp = unsafe {
            crate::syscall::nt::NtCreateIoCompletion(
                &raw mut iocp,
                0x001F_0003,
                core::ptr::null_mut(),
                0,
            )
        };
        // SAFETY: stack handles.
        let st_wcp = unsafe {
            crate::syscall::nt::NtCreateWaitCompletionPacket(
                &raw mut wcp,
                0x001F_0003,
                core::ptr::null_mut(),
            )
        };
        if st_iocp != STATUS_SUCCESS || st_wcp != STATUS_SUCCESS {
            if !wcp.is_null() {
                let _ = crate::syscall::nt::NtClose(wcp);
            }
            if !iocp.is_null() {
                let _ = crate::syscall::nt::NtClose(iocp);
            }
            return Err("failed to create IOCP/WCP for WmiGuid wait test");
        }
        let mut already = 0xFFu8;
        // SAFETY: live IOCP, WCP, and WmiGuid handles.
        let st_assoc = unsafe {
            crate::syscall::nt::NtAssociateWaitCompletionPacket(
                wcp,
                iocp,
                h_evt_sync,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
                0,
                &raw mut already,
            )
        };
        // Also verify closing an associated `WaitCompletionPacket` without an
        // explicit `NtCancelWaitCompletionPacket` unlinks the wait, prevents
        // stale IOCP posting on subsequent signal, and leaks zero pool blocks
        // (matching Windows 10 19045.2006).
        let mut wcp2 = Handle::NULL;
        let mut ev_wcp = Handle::NULL;
        // SAFETY: stack handles.
        let st_wcp2 = unsafe {
            crate::syscall::nt::NtCreateWaitCompletionPacket(
                &raw mut wcp2,
                0x001F_0003,
                core::ptr::null_mut(),
            )
        };
        // SAFETY: stack handles.
        let st_ev2 = unsafe {
            crate::syscall::nt::NtCreateEvent(
                &raw mut ev_wcp,
                0x001F_0003,
                core::ptr::null_mut(),
                0,
                0,
            )
        };
        if st_wcp2 != STATUS_SUCCESS || st_ev2 != STATUS_SUCCESS {
            if !wcp2.is_null() {
                let _ = crate::syscall::nt::NtClose(wcp2);
            }
            if !ev_wcp.is_null() {
                let _ = crate::syscall::nt::NtClose(ev_wcp);
            }
            let _ = crate::syscall::nt::NtClose(wcp);
            let _ = crate::syscall::nt::NtClose(iocp);
            return Err("failed to create WCP/Event for close-cancellation test");
        }
        let mut already2 = 0xFFu8;
        // SAFETY: live IOCP, WCP, and Event handles.
        let st_assoc2 = unsafe {
            crate::syscall::nt::NtAssociateWaitCompletionPacket(
                wcp2,
                iocp,
                ev_wcp,
                0x1234usize as *mut c_void,
                core::ptr::null_mut(),
                0,
                0,
                &raw mut already2,
            )
        };
        let _ = crate::syscall::nt::NtClose(wcp2);
        let mut prev_state = 0i32;
        // SAFETY: live Event handle and stack out-param.
        let _ = unsafe { crate::syscall::nt::NtSetEvent(ev_wcp, &raw mut prev_state) };
        let mut key_out: *mut c_void = core::ptr::null_mut();
        let mut apc_out: *mut c_void = core::ptr::null_mut();
        let mut rem_iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        let mut zero_rem = 0i64;
        // SAFETY: live IOCP handle and stack out-params.
        let st_rem = unsafe {
            crate::syscall::nt::NtRemoveIoCompletion(
                iocp,
                &raw mut key_out,
                &raw mut apc_out,
                &raw mut rem_iosb,
                &raw mut zero_rem,
            )
        };
        let _ = crate::syscall::nt::NtClose(ev_wcp);
        let st_cancel = if st_assoc == STATUS_SUCCESS {
            crate::syscall::nt::NtCancelWaitCompletionPacket(wcp, 0)
        } else {
            STATUS_SUCCESS
        };
        let _ = crate::syscall::nt::NtClose(wcp);
        let _ = crate::syscall::nt::NtClose(iocp);
        if st_assoc != STATUS_SUCCESS
            || already != 0
            || st_cancel != STATUS_SUCCESS
            || st_assoc2 != STATUS_SUCCESS
            || already2 != 0
            || st_rem != STATUS_TIMEOUT
        {
            return Err("NtAssociateWaitCompletionPacket on WmiGuid or WCP close-cancel failed");
        }

        // 2) `IOCTL_WMI_QUERY_ALL_DATA` validation edge cases.
        let mut in_hdr = [0u8; 48];
        let mut out_buf = [0u8; 256];
        let qad = |in_slice: &[u8], out_slice: &mut [u8]| -> (NTSTATUS, usize) {
            let mut io = IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            // SAFETY: caller buffers live across synchronous `NtDeviceIoControlFile`.
            let st = unsafe {
                crate::syscall::nt::NtDeviceIoControlFile(
                    dev_h,
                    Handle::NULL,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    &raw mut io,
                    IOCTL_WMI_QUERY_ALL_DATA,
                    in_slice.as_ptr().cast_mut().cast(),
                    in_slice.len() as u32,
                    out_slice.as_mut_ptr().cast(),
                    out_slice.len() as u32,
                )
            };
            (st, io.Information)
        };
        if qad(&in_hdr[..40], &mut out_buf[..72]).0 != STATUS_UNSUCCESSFUL {
            return Err("IOCTL_WMI_QUERY_ALL_DATA(in=40) did not fail with STATUS_UNSUCCESSFUL");
        }
        if qad(&in_hdr, &mut out_buf[..56]).0 != STATUS_BUFFER_TOO_SMALL {
            return Err(
                "IOCTL_WMI_QUERY_ALL_DATA(out=56) did not fail with STATUS_BUFFER_TOO_SMALL",
            );
        }
        // Flags == 0 -> STATUS_UNSUCCESSFUL.
        if qad(&in_hdr, &mut out_buf[..72]).0 != STATUS_UNSUCCESSFUL {
            return Err("IOCTL_WMI_QUERY_ALL_DATA(flags=0) did not fail with STATUS_UNSUCCESSFUL");
        }
        // Set WNODE_FLAG_ALL_DATA (1) with null handle -> STATUS_INVALID_HANDLE.
        in_hdr[0..4].copy_from_slice(&48u32.to_le_bytes());
        in_hdr[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
        if qad(&in_hdr, &mut out_buf[..72]).0 != STATUS_INVALID_HANDLE {
            return Err(
                "IOCTL_WMI_QUERY_ALL_DATA(null handle) did not return STATUS_INVALID_HANDLE",
            );
        }
        let _ = h_evt_nosync;
        in_hdr[0x10..0x18].copy_from_slice(&h_query.as_u64().to_le_bytes());
        // 3) Buffer too small for 0x48 + payload (out=72) -> STATUS_SUCCESS, info=56, WNODE_TOO_SMALL.
        let (st_small, info_small) = qad(&in_hdr, &mut out_buf[..72]);
        let small_flags = u32::from_le_bytes(out_buf[0x2C..0x30].try_into().unwrap_or([0; 4]));
        let small_need = u32::from_le_bytes(out_buf[0x30..0x34].try_into().unwrap_or([0; 4]));
        let expected_total = (0x48 + REVIEW_WMI_PAYLOAD.len()) as u32;
        if st_small != STATUS_SUCCESS
            || info_small != 56
            || small_flags != 0x20
            || small_need != expected_total
        {
            return Err(
                "IOCTL_WMI_QUERY_ALL_DATA did not return WNODE_TOO_SMALL on 72-byte buffer",
            );
        }
        // 4) Full query (out=256) -> STATUS_SUCCESS with provider payload.
        let (st_full, info_full) = qad(&in_hdr, &mut out_buf);
        if st_full != STATUS_SUCCESS
            || info_full != expected_total as usize
            || out_buf[0x48..0x48 + REVIEW_WMI_PAYLOAD.len()] != REVIEW_WMI_PAYLOAD
        {
            return Err("IOCTL_WMI_QUERY_ALL_DATA did not return provider WNODE_ALL_DATA payload");
        }
        // 5) `SystemDynamicTimeZoneInformation` (102) and
        //    `SystemSystemPartitionInformation` (98) contracts.
        let mut dtz = [0xAAu8; 432];
        let mut ret_len = 0u32;
        // SAFETY: stack buffers live across `NtQuerySystemInformation`.
        let st_dtz_short = unsafe {
            crate::syscall::nt::NtQuerySystemInformation(
                102,
                dtz.as_mut_ptr().cast(),
                16,
                &raw mut ret_len,
            )
        };
        if st_dtz_short != nk_ntabi::status::STATUS_INFO_LENGTH_MISMATCH || ret_len != 432 {
            return Err("NtQuerySystemInformation(102, 16) did not report 432-byte mismatch");
        }
        // SAFETY: stack buffers live across `NtQuerySystemInformation`.
        let st_dtz_ok = unsafe {
            crate::syscall::nt::NtQuerySystemInformation(
                102,
                dtz.as_mut_ptr().cast(),
                432,
                &raw mut ret_len,
            )
        };
        if st_dtz_ok != STATUS_SUCCESS || ret_len != 432 || dtz.iter().any(|&b| b != 0) {
            return Err("NtQuerySystemInformation(102, 432) failed or did not zero-fill UTC");
        }
        // SAFETY: stack out-param for `SystemSystemPartitionInformation` (98).
        let st_sp = unsafe {
            crate::syscall::nt::NtQuerySystemInformation(
                98,
                core::ptr::null_mut(),
                0,
                &raw mut ret_len,
            )
        };
        if st_sp != STATUS_BUFFER_TOO_SMALL
            && st_sp != nk_ntabi::status::STATUS_OBJECT_NAME_NOT_FOUND
        {
            return Err("NtQuerySystemInformation(98, 0) returned unexpected status");
        }
        let _ = STATUS_ACCESS_DENIED;
        verify_wmi_receive_notifications(&guid_oa)?;
        Ok(())
    })();

    let _ = crate::syscall::nt::NtClose(h_evt_sync);
    let _ = crate::syscall::nt::NtClose(h_evt_nosync);
    let _ = crate::syscall::nt::NtClose(h_query);
    let _ = crate::syscall::nt::NtClose(dev_h);
    if result.is_ok() {
        // Wait for `EVENT_WORKER` to deliver `IRP_MN_DISABLE_EVENTS` after last
        // `WmiGuid` event block closed, verifying enable/disable lifecycle.
        for _ in 0..200 {
            if REVIEW_WMI_DISABLES.load(Ordering::Acquire) > 0 {
                break;
            }
            // SAFETY: 1 ms relative sleep.
            unsafe { wait::wait(None, Some(-10_000)) };
        }
        // Let `EVENT_WORKER` drop its device ref and shrink its queue.
        // SAFETY: 5 ms relative sleep.
        unsafe { wait::wait(None, Some(-50_000)) };
        if REVIEW_WMI_ENABLES.load(Ordering::Acquire) == 0 {
            return Err("opening WmiGuid event consumer did not send IRP_MN_ENABLE_EVENTS");
        }
        if REVIEW_WMI_DISABLES.load(Ordering::Acquire) == 0 {
            return Err("closing last WmiGuid event consumer did not send IRP_MN_DISABLE_EVENTS");
        }
        if crate::testhooks::wmi_notif_block_count() != 0 {
            return Err("WMI notification block leaked after closing all WmiGuid handles");
        }
    }
    result
}

/// Verify `\??\WMIDataDevice` `IOCTL_WMI_RECEIVE_NOTIFICATIONS` (`0x228144`):
/// validation errors, cancel-safe async pending + `NtCancelIoFileEx`
/// (`STATUS_CANCELLED`), handle close completion (`STATUS_INVALID_HANDLE`),
/// and live `IoWMIWriteEvent` delivery (`WNODE_TOO_SMALL` -> resized retry).
fn verify_wmi_receive_notifications(
    guid_oa: &nk_ntabi::ob::OBJECT_ATTRIBUTES,
) -> Result<(), &'static str> {
    use alloc::vec::Vec;
    use nk_ntabi::etw::WNODE_HEADER;
    use nk_ntabi::io::{IO_STATUS_BLOCK, UNICODE_STRING};
    use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
    use nk_ntabi::status::{
        STATUS_CANCELLED, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_HANDLE, STATUS_PENDING,
        STATUS_SUCCESS,
    };

    const IOCTL_WMI_OPEN_GUID_FOR_EVENTS: u32 = 0x0022_4140;
    const IOCTL_WMI_RECEIVE_NOTIFICATIONS: u32 = 0x0022_8144;

    let dev_u16: Vec<u16> = "\\??\\WMIDataDevice".encode_utf16().collect();
    let mut dev_us = UNICODE_STRING {
        Length: (dev_u16.len() * 2) as u16,
        MaximumLength: (dev_u16.len() * 2) as u16,
        Buffer: dev_u16.as_ptr().cast_mut(),
    };
    let mut dev_oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &raw mut dev_us,
        Attributes: 0x40,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut dev_async = Handle::NULL;
    let mut open_iosb = IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    // Open asynchronously (`options = 0`, no `FILE_SYNCHRONOUS_IO_NONALERT`).
    // SAFETY: stack buffers live across `NtOpenFile`.
    let st_open = unsafe {
        crate::syscall::nt::NtOpenFile(
            &raw mut dev_async,
            0xC010_0000,
            &raw mut dev_oa,
            &raw mut open_iosb,
            7,
            0,
        )
    };
    if st_open != STATUS_SUCCESS {
        return Err("async NtOpenFile(\\??\\WMIDataDevice) failed");
    }

    let mut evt = Handle::NULL;
    // SAFETY: stack handle out-param.
    let st_evt = unsafe {
        crate::syscall::nt::NtCreateEvent(&raw mut evt, 0x001F_0003, core::ptr::null_mut(), 1, 0)
    };
    if st_evt != STATUS_SUCCESS {
        let _ = crate::syscall::nt::NtClose(dev_async);
        return Err("NtCreateEvent failed in WMI notification test");
    }

    let open_evt_guid = || -> Result<Handle, &'static str> {
        let mut blk = [
            core::ptr::from_ref(guid_oa).addr() as u64,
            0x0010_0004u64,
            0,
        ];
        let mut io = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        // SAFETY: stack buffers live across synchronous open-GUID IOCTL.
        let st = unsafe {
            crate::syscall::nt::NtDeviceIoControlFile(
                dev_async,
                evt,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut io,
                IOCTL_WMI_OPEN_GUID_FOR_EVENTS,
                blk.as_mut_ptr().cast(),
                24,
                blk.as_mut_ptr().cast(),
                24,
            )
        };
        if st != STATUS_SUCCESS {
            return Err("IOCTL_WMI_OPEN_GUID_FOR_EVENTS failed on async handle");
        }
        Ok(Handle::from_u64(blk[2]))
    };

    let res = (|| -> Result<(), &'static str> {
        let h1 = open_evt_guid()?;
        let mut in_buf = [0u8; 16];
        let mut out_buf = [0u8; 128];
        let mut io = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };

        // 1) Validation errors match Windows 10 19045.2006.
        in_buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        in_buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        in_buf[8..16].copy_from_slice(&h1.as_u64().to_le_bytes());
        // SAFETY: stack buffers live across failed synchronous IOCTL.
        let st_short_in = unsafe {
            crate::syscall::nt::NtDeviceIoControlFile(
                dev_async,
                evt,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut io,
                IOCTL_WMI_RECEIVE_NOTIFICATIONS,
                in_buf.as_mut_ptr().cast(),
                8,
                out_buf.as_mut_ptr().cast(),
                56,
            )
        };
        // SAFETY: stack buffers live across failed synchronous IOCTL.
        let st_short_out = unsafe {
            crate::syscall::nt::NtDeviceIoControlFile(
                dev_async,
                evt,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut io,
                IOCTL_WMI_RECEIVE_NOTIFICATIONS,
                in_buf.as_mut_ptr().cast(),
                16,
                out_buf.as_mut_ptr().cast(),
                48,
            )
        };
        in_buf[8..16].copy_from_slice(&0xDEAD0u64.to_le_bytes());
        // SAFETY: stack buffers live across failed synchronous IOCTL.
        let st_bad_h = unsafe {
            crate::syscall::nt::NtDeviceIoControlFile(
                dev_async,
                evt,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut io,
                IOCTL_WMI_RECEIVE_NOTIFICATIONS,
                in_buf.as_mut_ptr().cast(),
                16,
                out_buf.as_mut_ptr().cast(),
                56,
            )
        };
        if st_short_in != STATUS_INVALID_DEVICE_REQUEST
            || st_short_out != STATUS_INVALID_DEVICE_REQUEST
            || st_bad_h != STATUS_INVALID_HANDLE
        {
            let _ = crate::syscall::nt::NtClose(h1);
            return Err("IOCTL_WMI_RECEIVE_NOTIFICATIONS validation mismatch");
        }

        // 2) Async pending + `NtCancelIoFileEx` -> `STATUS_CANCELLED`.
        in_buf[8..16].copy_from_slice(&h1.as_u64().to_le_bytes());
        io = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        // SAFETY: stack buffers remain live until `NtWaitForSingleObject(evt)` returns.
        let st_pend = unsafe {
            crate::syscall::nt::NtDeviceIoControlFile(
                dev_async,
                evt,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut io,
                IOCTL_WMI_RECEIVE_NOTIFICATIONS,
                in_buf.as_mut_ptr().cast(),
                16,
                out_buf.as_mut_ptr().cast(),
                56,
            )
        };
        if st_pend != STATUS_PENDING {
            let _ = crate::syscall::nt::NtClose(h1);
            return Err("IOCTL_WMI_RECEIVE_NOTIFICATIONS did not pend when queue empty");
        }
        let mut cancel_io = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        // SAFETY: `io` matches the pending request on `dev_async`.
        let st_can = unsafe {
            crate::syscall::nt::NtCancelIoFileEx(
                dev_async,
                (&raw mut io).cast(),
                &raw mut cancel_io,
            )
        };
        let mut t500 = -5_000_000i64;
        // SAFETY: valid event handle and stack timeout.
        let st_wait = unsafe { crate::syscall::nt::NtWaitForSingleObject(evt, 0, &raw mut t500) };
        if st_can != STATUS_SUCCESS || st_wait != STATUS_SUCCESS || io.Status != STATUS_CANCELLED {
            let _ = crate::syscall::nt::NtClose(h1);
            return Err("IOCTL_WMI_RECEIVE_NOTIFICATIONS cancel did not complete STATUS_CANCELLED");
        }

        // 3) Closing a watched `WmiGuid` handle completes pending IRP with `STATUS_INVALID_HANDLE`.
        io = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        // SAFETY: stack buffers remain live until `NtWaitForSingleObject(evt)` returns.
        let st_pend2 = unsafe {
            crate::syscall::nt::NtDeviceIoControlFile(
                dev_async,
                evt,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut io,
                IOCTL_WMI_RECEIVE_NOTIFICATIONS,
                in_buf.as_mut_ptr().cast(),
                16,
                out_buf.as_mut_ptr().cast(),
                56,
            )
        };
        let _ = crate::syscall::nt::NtClose(h1);
        if st_pend2 != STATUS_PENDING {
            return Err("IOCTL_WMI_RECEIVE_NOTIFICATIONS(2) did not pend");
        }
        let mut t500b = -5_000_000i64;
        // SAFETY: valid event handle and stack timeout.
        let st_wait2 = unsafe { crate::syscall::nt::NtWaitForSingleObject(evt, 0, &raw mut t500b) };
        if st_wait2 != STATUS_SUCCESS || io.Status != STATUS_INVALID_HANDLE {
            return Err(
                "closing watched WmiGuid did not complete pending RN IRP with STATUS_INVALID_HANDLE",
            );
        }

        // 4) Live `IoWMIWriteEvent` wakes a 56-byte waiter with `WNODE_TOO_SMALL`,
        //    then resized retry receives the full event payload synchronously.
        let h2 = open_evt_guid()?;
        in_buf[8..16].copy_from_slice(&h2.as_u64().to_le_bytes());
        io = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        // SAFETY: stack buffers remain live until event wakeup below.
        let st_pend3 = unsafe {
            crate::syscall::nt::NtDeviceIoControlFile(
                dev_async,
                evt,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut io,
                IOCTL_WMI_RECEIVE_NOTIFICATIONS,
                in_buf.as_mut_ptr().cast(),
                16,
                out_buf.as_mut_ptr().cast(),
                56,
            )
        };
        if st_pend3 != STATUS_PENDING {
            let _ = crate::syscall::nt::NtClose(h2);
            return Err("IOCTL_WMI_RECEIVE_NOTIFICATIONS(3) did not pend");
        }
        const EV_SIZE: usize = 80;
        let ev_block = pool::alloc_zeroed(EV_SIZE, u32::from_le_bytes(*b"WmiT"));
        if ev_block.is_null() {
            let _ = crate::syscall::nt::NtClose(h2);
            return Err("no pool for test WMI event");
        }
        // SAFETY: `ev_block` is `EV_SIZE` (80) bytes of freshly allocated pool.
        unsafe {
            let hdr = ev_block.cast::<WNODE_HEADER>();
            (*hdr).BufferSize = EV_SIZE as u32;
            (*hdr).ProviderId = 0x42;
            (*hdr).Guid = REVIEW_WMI_GUID_BYTES
                .as_ptr()
                .cast::<nk_ntabi::etw::GUID>()
                .read_unaligned();
            (*hdr).Flags = 0x0000_0004; // WNODE_FLAG_SINGLE_ITEM
            core::ptr::copy_nonoverlapping(
                REVIEW_WMI_PAYLOAD.as_ptr(),
                ev_block.add(0x30),
                REVIEW_WMI_PAYLOAD.len(),
            );
            let _ = crate::io::exports::IoWMIWriteEvent(ev_block.cast());
        }
        let mut t500c = -5_000_000i64;
        // SAFETY: valid event handle and stack timeout.
        let st_wait3 = unsafe { crate::syscall::nt::NtWaitForSingleObject(evt, 0, &raw mut t500c) };
        let ts_flags = u32::from_le_bytes(out_buf[0x2C..0x30].try_into().unwrap_or([0; 4]));
        let ts_need = u32::from_le_bytes(out_buf[0x30..0x34].try_into().unwrap_or([0; 4]));
        if st_wait3 != STATUS_SUCCESS
            || io.Status != STATUS_SUCCESS
            || io.Information != 56
            || ts_flags != 0x20
            || ts_need != EV_SIZE as u32
        {
            let _ = crate::syscall::nt::NtClose(h2);
            return Err("IoWMIWriteEvent did not wake 56-byte waiter with WNODE_TOO_SMALL");
        }
        // Resized retry (128 bytes) completes immediately with the buffered 80-byte event.
        io = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        // SAFETY: stack buffers live across synchronous retry.
        let st_retry = unsafe {
            crate::syscall::nt::NtDeviceIoControlFile(
                dev_async,
                evt,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut io,
                IOCTL_WMI_RECEIVE_NOTIFICATIONS,
                in_buf.as_mut_ptr().cast(),
                16,
                out_buf.as_mut_ptr().cast(),
                128,
            )
        };
        if st_retry != STATUS_SUCCESS
            || io.Information != EV_SIZE
            || out_buf[0x30..0x30 + REVIEW_WMI_PAYLOAD.len()] != REVIEW_WMI_PAYLOAD
        {
            let _ = crate::syscall::nt::NtClose(h2);
            return Err("resized IOCTL_WMI_RECEIVE_NOTIFICATIONS retry did not receive WMI event");
        }
        // 5) `WNODE_FLAG_EVENT_REFERENCE` (`0x2000`) resolves asynchronously
        //    via `IRP_MN_QUERY_SINGLE_INSTANCE` and wakes a pending waiter.
        io = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        out_buf.fill(0);
        // SAFETY: stack buffers live across pending + wait below.
        let st_pend_ref = unsafe {
            crate::syscall::nt::NtDeviceIoControlFile(
                dev_async,
                evt,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut io,
                IOCTL_WMI_RECEIVE_NOTIFICATIONS,
                in_buf.as_mut_ptr().cast(),
                16,
                out_buf.as_mut_ptr().cast(),
                256,
            )
        };
        if st_pend_ref != STATUS_PENDING {
            let _ = crate::syscall::nt::NtClose(h2);
            return Err("event-reference waiter did not pend");
        }
        const REF_SIZE: usize = 0x50;
        let ref_block = pool::alloc_zeroed(REF_SIZE, u32::from_le_bytes(*b"WmiE"));
        if ref_block.is_null() {
            let _ = crate::syscall::nt::NtClose(h2);
            return Err("no memory for WNODE_EVENT_REFERENCE test block");
        }
        // SAFETY: `ref_block` is a valid `REF_SIZE`-byte pool allocation.
        let st_fire_ref = unsafe {
            let hdr = ref_block.cast::<WNODE_HEADER>();
            (*hdr).BufferSize = REF_SIZE as u32;
            (*hdr).ProviderId = 0;
            (*hdr).Guid = core::ptr::read_unaligned(REVIEW_WMI_GUID_BYTES.as_ptr().cast());
            (*hdr).Flags = crate::lib::tracing::wmi::WNODE_FLAG_EVENT_REFERENCE;
            core::ptr::copy_nonoverlapping(REVIEW_WMI_GUID_BYTES.as_ptr(), ref_block.add(0x30), 16);
            ref_block
                .add(0x40)
                .cast::<u32>()
                .write_unaligned(REVIEW_WMI_PAYLOAD.len() as u32);
            // Counted UTF-16LE TargetInstanceName = "Tst" (6 bytes).
            ref_block.add(0x44).cast::<u16>().write_unaligned(6);
            ref_block
                .add(0x46)
                .cast::<u16>()
                .write_unaligned(u16::from(b'T'));
            ref_block
                .add(0x48)
                .cast::<u16>()
                .write_unaligned(u16::from(b's'));
            ref_block
                .add(0x4A)
                .cast::<u16>()
                .write_unaligned(u16::from(b't'));
            crate::io::exports::IoWMIWriteEvent(ref_block.cast())
        };
        let mut ref_timeout: i64 = -5_000_000; // 500 ms
        // SAFETY: `evt` is a valid kernel handle.
        let st_wait_ref =
            unsafe { crate::syscall::nt::NtWaitForSingleObject(evt, 0, &raw mut ref_timeout) };
        let _ = crate::syscall::nt::NtClose(h2);
        let res_flags = u32::from_le_bytes(out_buf[0x2C..0x30].try_into().unwrap_or([0; 4]));
        let res_data_off =
            u32::from_le_bytes(out_buf[0x38..0x3C].try_into().unwrap_or([0; 4])) as usize;
        if st_fire_ref != STATUS_SUCCESS
            || st_wait_ref != STATUS_SUCCESS
            || io.Status != STATUS_SUCCESS
            || (res_flags & crate::lib::tracing::wmi::WNODE_FLAG_EVENT_ITEM) == 0
            || res_data_off + REVIEW_WMI_PAYLOAD.len() > io.Information
            || out_buf[res_data_off..res_data_off + REVIEW_WMI_PAYLOAD.len()] != REVIEW_WMI_PAYLOAD
        {
            return Err("WNODE_FLAG_EVENT_REFERENCE did not resolve and deliver target payload");
        }
        Ok(())
    })();

    let _ = crate::syscall::nt::NtClose(evt);
    let _ = crate::syscall::nt::NtClose(dev_async);
    res
}

/// `IoWMIOpenBlock` + `IoWMIQueryAllData` + `IoWMIQuerySingleInstance` must
/// dispatch `IRP_MN_QUERY_ALL_DATA` / `IRP_MN_QUERY_SINGLE_INSTANCE` to the
/// registered WMI provider and return its payload without leaking pool blocks.
fn io_wmi_query_block() -> Result<(), &'static str> {
    use crate::io::exports::{
        IoWMIOpenBlock, IoWMIQueryAllData, IoWMIQuerySingleInstance, IoWMIRegistrationControl,
    };
    use nk_ntabi::io::{DO_DEVICE_INITIALIZING, IRP_MJ_SYSTEM_CONTROL, UNICODE_STRING};
    use nk_ntabi::status::STATUS_SUCCESS;

    const WMIREG_ACTION_REGISTER: u32 = 1;
    const WMIREG_ACTION_DEREGISTER: u32 = 2;

    let before = pool::usage_excluding_workers().blocks;
    let drv_size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let driver = pool::alloc_zeroed(drv_size, u32::from_le_bytes(*b"Test")).cast::<DRIVER_OBJECT>();
    if driver.is_null() {
        return Err("no memory for wmi test driver");
    }
    let after_driver = pool::usage_excluding_workers().blocks;
    // SAFETY: `driver` lives until cleanup below.
    unsafe {
        (*driver).MajorFunction[IRP_MJ_SYSTEM_CONTROL as usize] =
            crate::kcore::seh::DriverFn::some(review_wmi_sysctrl);
    }
    let mut verdict: Result<(), &'static str> = Ok(());
    REVIEW_WMI_ENABLES.store(0, Ordering::Release);
    REVIEW_WMI_DISABLES.store(0, Ordering::Release);
    for iter in 0..8u32 {
        let mut device: *mut DEVICE_OBJECT = core::ptr::null_mut();
        let iter_res = (|| -> Result<(), &'static str> {
            // SAFETY: `driver` lives until cleanup below.
            unsafe {
                if IoCreateDevice(driver, 0, core::ptr::null(), 0x22, 0, 0, &raw mut device)
                    != STATUS_SUCCESS
                {
                    return Err("IoCreateDevice failed");
                }
                (*device)
                    .Flags
                    .fetch_and(!DO_DEVICE_INITIALIZING, Ordering::AcqRel);
                if IoWMIRegistrationControl(device.cast(), WMIREG_ACTION_REGISTER) != STATUS_SUCCESS
                {
                    return Err("IoWMIRegistrationControl(REGISTER) failed");
                }
                // Wait up to 200ms for the WMI worker to send `IRP_MN_REGINFO_EX`.
                let mut block: *mut crate::io::wmi::WmiGuidBlock = core::ptr::null_mut();
                let mut opened = false;
                for _ in 0..2000 {
                    if IoWMIOpenBlock(REVIEW_WMI_GUID_BYTES.as_ptr().cast(), 0, &raw mut block)
                        == STATUS_SUCCESS
                        && !block.is_null()
                    {
                        opened = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
                if !opened {
                    for _ in 0..40 {
                        if IoWMIOpenBlock(REVIEW_WMI_GUID_BYTES.as_ptr().cast(), 0, &raw mut block)
                            == STATUS_SUCCESS
                            && !block.is_null()
                        {
                            opened = true;
                            break;
                        }
                        let _ = wait::wait(None, Some(-50_000)); // 5 ms
                    }
                }
                if !opened {
                    let _ = IoWMIRegistrationControl(device.cast(), WMIREG_ACTION_DEREGISTER);
                    return Err("IoWMIOpenBlock did not find registered test GUID");
                }

                let mut all_buf = [0u8; 256];
                let mut all_size = all_buf.len() as u32;
                let mut single_buf = [0u8; 256];
                let mut single_size = single_buf.len() as u32;
                let (all_st, single_st) = if iter == 0 {
                    let all_st =
                        IoWMIQueryAllData(block, &raw mut all_size, all_buf.as_mut_ptr().cast());
                    let inst_u16: [u16; 4] = [u16::from(b'T'), u16::from(b's'), u16::from(b't'), 0];
                    let inst_name = UNICODE_STRING {
                        Length: 6,
                        MaximumLength: 8,
                        Buffer: inst_u16.as_ptr().cast_mut(),
                    };
                    let single_st = IoWMIQuerySingleInstance(
                        block,
                        &raw const inst_name,
                        &raw mut single_size,
                        single_buf.as_mut_ptr().cast(),
                    );
                    if let Err(msg) = verify_wmi_data_device_query_and_wait() {
                        ObfDereferenceObject(block.cast());
                        let _ = IoWMIRegistrationControl(device.cast(), WMIREG_ACTION_DEREGISTER);
                        return Err(msg);
                    }
                    // Multi-provider chaining: register a second device on the
                    // same GUID and verify `IoWMIQueryAllData` returns both
                    // `WNODE_ALL_DATA` blocks linked via `WNODE_HEADER.Linkage`.
                    let mut device2: *mut DEVICE_OBJECT = core::ptr::null_mut();
                    let chain_res = (|| -> Result<(), &'static str> {
                        if IoCreateDevice(
                            driver,
                            0,
                            core::ptr::null(),
                            0x22,
                            0,
                            0,
                            &raw mut device2,
                        ) != STATUS_SUCCESS
                        {
                            return Err("IoCreateDevice(device2) failed");
                        }
                        (*device2)
                            .Flags
                            .fetch_and(!DO_DEVICE_INITIALIZING, Ordering::AcqRel);
                        if IoWMIRegistrationControl(device2.cast(), WMIREG_ACTION_REGISTER)
                            != STATUS_SUCCESS
                        {
                            return Err("IoWMIRegistrationControl(REGISTER, device2) failed");
                        }
                        let mut two_buf = [0u8; 256];
                        let mut chained_ok = false;
                        for _ in 0..40 {
                            let mut sz = two_buf.len() as u32;
                            if IoWMIQueryAllData(block, &raw mut sz, two_buf.as_mut_ptr().cast())
                                == STATUS_SUCCESS
                                && (sz as usize) >= 0xA0
                            {
                                let link0 = u32::from_le_bytes(
                                    two_buf[0x28..0x2C].try_into().unwrap_or([0; 4]),
                                ) as usize;
                                if link0 == 0x50
                                    && link0 + 0x50 == sz as usize
                                    && u32::from_le_bytes(
                                        two_buf[link0 + 0x28..link0 + 0x2C]
                                            .try_into()
                                            .unwrap_or([1; 4]),
                                    ) == 0
                                    && two_buf
                                        [link0 + 0x48..link0 + 0x48 + REVIEW_WMI_PAYLOAD.len()]
                                        == REVIEW_WMI_PAYLOAD
                                {
                                    // Verify too-small reports the full chained size (0xA0).
                                    let mut small_sz = 0x60u32;
                                    let small_st = IoWMIQueryAllData(
                                        block,
                                        &raw mut small_sz,
                                        two_buf.as_mut_ptr().cast(),
                                    );
                                    if small_st == nk_ntabi::status::STATUS_BUFFER_TOO_SMALL
                                        && small_sz == 0xA0
                                    {
                                        chained_ok = true;
                                        break;
                                    }
                                }
                            }
                            let _ = wait::wait(None, Some(-50_000));
                        }
                        let _ = IoWMIRegistrationControl(device2.cast(), WMIREG_ACTION_DEREGISTER);
                        if !chained_ok {
                            return Err(
                                "multi-provider IoWMIQueryAllData did not chain via Linkage",
                            );
                        }
                        Ok(())
                    })();
                    if !device2.is_null() {
                        crate::io::exports::IoDeleteDevice(device2);
                    }
                    if let Err(msg) = chain_res {
                        ObfDereferenceObject(block.cast());
                        let _ = IoWMIRegistrationControl(device.cast(), WMIREG_ACTION_DEREGISTER);
                        return Err(msg);
                    }
                    (all_st, single_st)
                } else {
                    (STATUS_SUCCESS, STATUS_SUCCESS)
                };

                ObfDereferenceObject(block.cast());
                if IoWMIRegistrationControl(device.cast(), WMIREG_ACTION_DEREGISTER)
                    != STATUS_SUCCESS
                {
                    return Err("IoWMIRegistrationControl(DEREGISTER) failed");
                }
                // Once `DEREGISTER` returns `STATUS_SUCCESS`, WMI (including
                // its registration worker) must hold no remaining OB reference
                // on `device`.
                if crate::object::object::pointer_count(device.cast()).load(Ordering::Acquire) != 1
                {
                    return Err("IoWMIRegistrationControl(DEREGISTER) left a WMI device reference");
                }

                if iter == 0 {
                    if all_st != STATUS_SUCCESS
                        || (all_size as usize) < 0x48 + REVIEW_WMI_PAYLOAD.len()
                        || all_buf[0x48..0x48 + REVIEW_WMI_PAYLOAD.len()] != REVIEW_WMI_PAYLOAD
                    {
                        return Err("IoWMIQueryAllData did not return provider payload");
                    }
                    let single_off =
                        u32::from_le_bytes(single_buf[0x38..0x3C].try_into().unwrap_or([0; 4]))
                            as usize;
                    if single_st != STATUS_SUCCESS
                        || single_off + REVIEW_WMI_PAYLOAD.len() > single_size as usize
                        || single_buf[single_off..single_off + REVIEW_WMI_PAYLOAD.len()]
                            != REVIEW_WMI_PAYLOAD
                    {
                        return Err("IoWMIQuerySingleInstance did not return provider payload");
                    }
                }
            }
            Ok(())
        })();

        if !device.is_null() {
            // SAFETY: `device` was deregistered above.
            unsafe { IoDeleteDevice(device) };
        }
        if let Err(e) = iter_res {
            verdict = Err(e);
            break;
        }
        if pool::usage_excluding_workers().blocks != after_driver {
            verdict = Err("io.wmi.query-block leaked pool blocks");
            break;
        }
    }
    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { pool::free(driver.cast()) }.ok();
    if verdict.is_ok() && pool::usage_excluding_workers().blocks != before {
        return Err("io.wmi.query-block leaked pool blocks");
    }
    verdict
}

/// `NtCreateRegistryTransaction` / `NtOpenRegistryTransaction` /
/// `NtCommitRegistryTransaction` / `NtRollbackRegistryTransaction` lifecycle
/// and leak check.
fn tm_reg_tx_lifecycle() -> Result<(), &'static str> {
    use crate::syscall::nt::{
        NtCommitRegistryTransaction, NtCreateRegistryTransaction, NtOpenRegistryTransaction,
        NtRollbackRegistryTransaction,
    };
    use nk_ntabi::ob::{OBJ_KERNEL_HANDLE, OBJECT_ATTRIBUTES};
    use nk_ntabi::status::STATUS_SUCCESS;

    let before = pool::usage_excluding_workers().blocks;
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: core::ptr::null_mut(),
        Attributes: OBJ_KERNEL_HANDLE,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut h1 = nk_ntabi::ob::Handle::NULL;
    // SAFETY: local kernel pointers, kernel handle closed below.
    let st1 = unsafe { NtCreateRegistryTransaction(&raw mut h1, 0x001F_003F, &raw const oa, 0) };
    if st1 != STATUS_SUCCESS || h1.is_null() {
        return Err("NtCreateRegistryTransaction(commit) failed");
    }
    let commit_st = NtCommitRegistryTransaction(h1, 0);
    // Double commit on an already-committed transaction must fail.
    let commit2_st = NtCommitRegistryTransaction(h1, 0);
    let _ = handle::close(h1.as_u64());
    if commit_st != STATUS_SUCCESS {
        return Err("NtCommitRegistryTransaction failed");
    }
    if commit2_st == STATUS_SUCCESS {
        return Err("NtCommitRegistryTransaction succeeded twice");
    }

    let mut h2 = nk_ntabi::ob::Handle::NULL;
    // SAFETY: local kernel pointers, kernel handle closed below.
    let st2 = unsafe { NtCreateRegistryTransaction(&raw mut h2, 0x001F_003F, &raw const oa, 0) };
    if st2 != STATUS_SUCCESS || h2.is_null() {
        return Err("NtCreateRegistryTransaction(rollback) failed");
    }
    let rb_st = NtRollbackRegistryTransaction(h2, 0);
    let _ = handle::close(h2.as_u64());
    if rb_st != STATUS_SUCCESS {
        return Err("NtRollbackRegistryTransaction failed");
    }
    // Opening an unnamed/non-existent registry transaction must fail cleanly.
    let mut h_open = nk_ntabi::ob::Handle::NULL;
    // SAFETY: local kernel pointers.
    if unsafe { NtOpenRegistryTransaction(&raw mut h_open, 0x001F_003F, &raw const oa) }
        == STATUS_SUCCESS
    {
        let _ = handle::close(h_open.as_u64());
        return Err("NtOpenRegistryTransaction succeeded on unnamed OA");
    }
    // Invalid handle must be rejected cleanly.
    if NtCommitRegistryTransaction(nk_ntabi::ob::Handle::NULL, 0) == STATUS_SUCCESS {
        return Err("NtCommitRegistryTransaction accepted null handle");
    }
    if pool::usage_excluding_workers().blocks != before {
        return Err("tm_reg_tx_lifecycle leaked pool blocks");
    }
    Ok(())
}

/// `NtPowerInformation` returns valid `SYSTEM_POWER_CAPABILITIES` (4) and
/// `SYSTEM_BATTERY_STATE` (5) structs and rejects undersized buffers.
fn po_info_capabilities() -> Result<(), &'static str> {
    use crate::syscall::nt::NtPowerInformation;
    use nk_ntabi::status::{STATUS_BUFFER_TOO_SMALL, STATUS_SUCCESS};

    let mut small = [0u8; 4];
    // SAFETY: local kernel buffer.
    let st_small =
        unsafe { NtPowerInformation(4, core::ptr::null_mut(), 0, small.as_mut_ptr().cast(), 4) };
    if st_small != STATUS_BUFFER_TOO_SMALL {
        return Err("NtPowerInformation(4) accepted undersized buffer");
    }
    // SAFETY: local kernel buffer.
    let st_small_batt =
        unsafe { NtPowerInformation(5, core::ptr::null_mut(), 0, small.as_mut_ptr().cast(), 4) };
    if st_small_batt != STATUS_BUFFER_TOO_SMALL {
        return Err("NtPowerInformation(5) accepted undersized buffer");
    }
    let mut caps = [0u8; 76];
    // SAFETY: local kernel buffer of 76 bytes (`sizeof(SYSTEM_POWER_CAPABILITIES)`).
    let st_caps =
        unsafe { NtPowerInformation(4, core::ptr::null_mut(), 0, caps.as_mut_ptr().cast(), 76) };
    if st_caps != STATUS_SUCCESS
        || caps[7] != 1
        || u32::from_le_bytes([caps[68], caps[69], caps[70], caps[71]]) != 1
    {
        return Err("NtPowerInformation(SystemPowerCapabilities) returned unexpected fields");
    }
    let mut batt = [0u8; 32];
    // SAFETY: local kernel buffer of 32 bytes (`sizeof(SYSTEM_BATTERY_STATE)`).
    let st_batt =
        unsafe { NtPowerInformation(5, core::ptr::null_mut(), 0, batt.as_mut_ptr().cast(), 32) };
    if st_batt != STATUS_SUCCESS || batt[0] != 1 || batt[1] != 0 {
        return Err("NtPowerInformation(SystemBatteryState) did not report AC online, no battery");
    }
    Ok(())
}

/// `NtTraceControl` session start, query, max-loggers, and stop lifecycle.
fn etw_trace_control() -> Result<(), &'static str> {
    use crate::syscall::nt::NtTraceControl;
    use nk_ntabi::status::{
        STATUS_OBJECT_NAME_COLLISION, STATUS_SUCCESS, STATUS_WMI_INSTANCE_NOT_FOUND,
    };

    let mut max_loggers = 0u32;
    let mut ret_len = 0u32;
    // SAFETY: local kernel buffers.
    let st_max = unsafe {
        NtTraceControl(
            42,
            core::ptr::null(),
            0,
            (&raw mut max_loggers).cast(),
            4,
            &raw mut ret_len,
        )
    };
    if st_max != STATUS_SUCCESS || max_loggers < 16 {
        return Err("NtTraceControl(GetMaxLoggers) failed");
    }

    // Build a minimal `WMI_LOGGER_INFORMATION` (0xB0 header + UTF-16 session name).
    let mut buf = [0u8; 0xB0 + 24];
    let total = buf.len() as u32;
    buf[0..4].copy_from_slice(&total.to_le_bytes());
    // `LoggerName` UNICODE_STRING at offset 0x90 (Length=22, MaxLength=24, Buffer=offset 0xB0).
    let name_ptr = buf.as_mut_ptr().wrapping_add(0xB0) as u64;
    buf[0x90..0x92].copy_from_slice(&22u16.to_le_bytes());
    buf[0x92..0x94].copy_from_slice(&24u16.to_le_bytes());
    buf[0x98..0xA0].copy_from_slice(&name_ptr.to_le_bytes());
    for (i, c) in "NkSelfTrace\0".encode_utf16().enumerate() {
        buf[0xB0 + i * 2..0xB0 + i * 2 + 2].copy_from_slice(&c.to_le_bytes());
    }
    let reset_out = |out: &mut [u8; 0xB0 + 24]| {
        out.fill(0);
        out[0..4].copy_from_slice(&total.to_le_bytes());
        let p = out.as_mut_ptr().wrapping_add(0xB0) as u64;
        out[0x92..0x94].copy_from_slice(&24u16.to_le_bytes());
        out[0x98..0xA0].copy_from_slice(&p.to_le_bytes());
    };
    let mut out = [0u8; 0xB0 + 24];
    reset_out(&mut out);

    let ctrl = |op: u32, inp: &[u8], outp: &mut [u8], rl: &mut u32| -> nk_ntabi::status::NTSTATUS {
        let in_ptr = if inp.is_empty() {
            core::ptr::null()
        } else {
            inp.as_ptr().cast()
        };
        let out_ptr = if outp.is_empty() {
            core::ptr::null_mut()
        } else {
            outp.as_mut_ptr().cast()
        };
        // SAFETY: `inp` and `outp` are live kernel slices of their stated lengths.
        unsafe {
            NtTraceControl(
                op,
                in_ptr,
                inp.len() as u32,
                out_ptr,
                outp.len() as u32,
                &raw mut *rl,
            )
        }
    };

    let st_start = ctrl(1, &buf, &mut out, &mut ret_len);
    if st_start != STATUS_SUCCESS {
        return Err("NtTraceControl(StartLogger) failed");
    }
    let logger_id = u16::from_le_bytes([out[8], out[9]]);

    // Duplicate session name must collide while active.
    let mut dup_out = [0u8; 0xB0 + 24];
    reset_out(&mut dup_out);
    let st_dup = ctrl(1, &buf, &mut dup_out, &mut ret_len);

    // UpdateLogger (op=4) and FlushLogger (op=5) must succeed on the active session.
    reset_out(&mut out);
    let st_update = ctrl(4, &buf, &mut out, &mut ret_len);
    reset_out(&mut out);
    let st_flush = ctrl(5, &buf, &mut out, &mut ret_len);
    if st_update != STATUS_SUCCESS || st_flush != STATUS_SUCCESS {
        let _ = ctrl(2, &buf, &mut out, &mut ret_len);
        return Err("NtTraceControl(UpdateLogger/FlushLogger) failed");
    }

    // Clear `out` before `QueryLogger` so we verify fresh output and matching logger ID.
    reset_out(&mut out);
    let st_query = ctrl(3, &buf, &mut out, &mut ret_len);
    let queried_id = u16::from_le_bytes([out[8], out[9]]);

    // Verify ETW post-enable registration notification queueing, `STATUS_MORE_ENTRIES`
    // on multi-packet dequeue, `NtTraceEvent`, explicit disconnect (`op = 14`),
    // and real `ETW_CONSUMER_TYPE` handle teardown signaling `DisconnectEvent`.
    let etw_proto_res: Result<(), &'static str> = (|| {
        use nk_ntabi::status::{STATUS_MORE_ENTRIES, STATUS_NO_MORE_ENTRIES};
        if logger_id == 0 {
            return Ok(());
        }
        let test_guid = [0xA5u8; 16];
        // Enable `test_guid` on `logger_id` BEFORE provider registration.
        let mut en_pkt = [0u8; 0x78];
        en_pkt[0x00..0x04].copy_from_slice(&3u32.to_le_bytes()); // ETW_NOTIFICATION_TYPE_ENABLE
        let en_len = en_pkt.len() as u32;
        en_pkt[0x04..0x08].copy_from_slice(&en_len.to_le_bytes());
        en_pkt[0x28..0x38].copy_from_slice(&test_guid);
        en_pkt[0x48..0x4C].copy_from_slice(&1u32.to_le_bytes()); // is_enabled = 1
        en_pkt[0x4C] = 4; // level
        en_pkt[0x4E..0x50].copy_from_slice(&logger_id.to_le_bytes());
        let mut en_out = [0u8; 0x48];
        let st_en = ctrl(17, &en_pkt, &mut en_out, &mut ret_len);
        if st_en != STATUS_SUCCESS {
            return Err("NtTraceControl(SendNotification/Enable) failed");
        }

        // Register `test_guid` twice so two enable notifications are queued for this PID.
        let mut reg_in = [0u8; 0xA0];
        reg_in[0..16].copy_from_slice(&test_guid);
        reg_in[20..24].copy_from_slice(&1u32.to_le_bytes());
        let mut reg_out1 = [0u8; 0xA0];
        let mut reg_out2 = [0u8; 0xA0];
        let st_r1 = ctrl(15, &reg_in, &mut reg_out1, &mut ret_len);
        reg_in[20..24].copy_from_slice(&2u32.to_le_bytes());
        let st_r2 = ctrl(15, &reg_in, &mut reg_out2, &mut ret_len);
        let reg_h1 = u64::from_le_bytes(reg_out1[0x18..0x20].try_into().unwrap());
        let reg_h2 = u64::from_le_bytes(reg_out2[0x18..0x20].try_into().unwrap());
        let reg_prop = u32::from_le_bytes(reg_out1[0x78..0x7C].try_into().unwrap());

        // Emit one event via `NtTraceEvent` with a payload descriptor while `reg_h1` is live.
        let mut st_ev = STATUS_SUCCESS;
        if reg_h1 != 0 {
            let payload_data = [0x11u8, 0x22, 0x33, 0x44];
            let desc = nk_ntabi::etw::EVENT_DATA_DESCRIPTOR {
                Ptr: payload_data.as_ptr().addr() as u64,
                Size: payload_data.len() as u32,
                Reserved: 0,
            };
            let mut ev_in = [0u8; 0x78];
            ev_in[0x28..0x2C].copy_from_slice(&1u32.to_le_bytes()); // UserDataCount
            ev_in[0x30..0x38].copy_from_slice(&((&raw const desc).addr() as u64).to_le_bytes());
            // SAFETY: local kernel event descriptor and payload buffers.
            st_ev = unsafe {
                crate::syscall::nt::NtTraceEvent(
                    nk_ntabi::ob::Handle::from_u64(reg_h1),
                    0x300,
                    ev_in.len() as u32,
                    ev_in.as_ptr().cast(),
                )
            };
        }

        // Drain the two queued notifications: 1st -> STATUS_MORE_ENTRIES, 2nd -> STATUS_SUCCESS.
        let mut nbuf = [0u8; 0x80];
        let st_n1 = ctrl(16, &[], &mut nbuf, &mut ret_len);
        let st_n2 = ctrl(16, &[], &mut nbuf, &mut ret_len);
        let st_n3 = ctrl(16, &[], &mut nbuf, &mut ret_len);
        if reg_h1 != 0 {
            let _ = handle::close(reg_h1);
        }
        if reg_h2 != 0 {
            let _ = handle::close(reg_h2);
        }
        if st_r1 != STATUS_SUCCESS || st_r2 != STATUS_SUCCESS || (reg_prop & 0x40) == 0 {
            return Err("NtTraceControl(RegisterUmGuid) failed or missed enable flag 0x40");
        }
        if st_ev != STATUS_SUCCESS {
            return Err("NtTraceEvent failed for enabled user-mode provider");
        }
        if st_n1 != STATUS_MORE_ENTRIES
            || st_n2 != STATUS_SUCCESS
            || st_n3 != STATUS_NO_MORE_ENTRIES
        {
            return Err("NtTraceControl(ReceiveNotification) STATUS_MORE_ENTRIES contract failed");
        }

        // Connect a real-time consumer backed by `ETW_CONSUMER_TYPE`, then close its
        // handle and verify `DisconnectEvent` is signaled by `EtwConsumerObject::drop`.
        let mut disc_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: local output handle in kernel mode.
        if unsafe {
            crate::syscall::nt::NtCreateEvent(&raw mut disc_h, 0x001F_0003, core::ptr::null(), 0, 0)
        } != STATUS_SUCCESS
        {
            return Err("NtCreateEvent failed in etw.trace.control");
        }
        let mut conn_in = [0u8; 0x60];
        conn_in[0x00..0x04].copy_from_slice(&u32::from(logger_id).to_le_bytes());
        conn_in[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes()); // reserve_size
        conn_in[0x08..0x10].copy_from_slice(&0x0001_0000u64.to_le_bytes()); // reserve_ptr
        conn_in[0x10..0x18].copy_from_slice(&0x0002_0000u64.to_le_bytes()); // bitmap_ptr
        conn_in[0x18..0x20].copy_from_slice(&disc_h.as_u64().to_le_bytes());
        let mut conn_out = [0u8; 0x60];
        let st_conn = ctrl(11, &conn_in, &mut conn_out, &mut ret_len);
        let connect_h = u64::from_le_bytes(conn_out[0x48..0x50].try_into().unwrap());
        let mut disc_signaled_before = 0i32;
        let mut disc_signaled_after = 0i32;
        if st_conn == STATUS_SUCCESS && connect_h != 0 {
            if let Ok(ev_obj) =
                handle::reference(disc_h.as_u64(), Some(&crate::object::object::EVENT_TYPE))
            {
                // SAFETY: `ev_obj` is a live `EVENT_TYPE` body (`KEVENT`).
                disc_signaled_before =
                    unsafe { crate::kcore::wait::read_state_event_raw(ev_obj.cast()) };
                let _ = handle::close(connect_h);
                // SAFETY: `ev_obj` is still held live.
                disc_signaled_after =
                    unsafe { crate::kcore::wait::read_state_event_raw(ev_obj.cast()) };
            } else {
                let _ = handle::close(connect_h);
            }
        }
        // Connect a second consumer and explicitly disconnect via `op = 14`.
        let mut st_disc = STATUS_SUCCESS;
        let mut conn_out2 = [0u8; 0x60];
        let st_conn2 = ctrl(11, &conn_in, &mut conn_out2, &mut ret_len);
        let connect_h2 = u64::from_le_bytes(conn_out2[0x48..0x50].try_into().unwrap());
        if st_conn2 == STATUS_SUCCESS && connect_h2 != 0 {
            let disc_in = connect_h2.to_le_bytes();
            st_disc = ctrl(14, &disc_in, &mut [], &mut ret_len);
            let _ = handle::close(connect_h2);
        }
        let _ = handle::close(disc_h.as_u64());
        if st_conn != STATUS_SUCCESS || connect_h == 0 {
            return Err("NtTraceControl(RealtimeConnect) failed");
        }
        if disc_signaled_before != 0 || disc_signaled_after == 0 {
            return Err("closing RealTimeConnectHandle did not signal DisconnectEvent");
        }
        if st_conn2 != STATUS_SUCCESS || st_disc != STATUS_SUCCESS {
            return Err("NtTraceControl(RealtimeDisconnectByHandle) failed");
        }
        Ok(())
    })();

    // Always stop the session so no trace session leaks on any assertion failure.
    reset_out(&mut out);
    let st_stop = ctrl(2, &buf, &mut out, &mut ret_len);

    // Post-stop query must report `STATUS_WMI_INSTANCE_NOT_FOUND`.
    reset_out(&mut out);
    let st_after_stop = ctrl(3, &buf, &mut out, &mut ret_len);

    // Rule 9 OOM sweep on `StartLogger`: every refused allocation must return
    // `STATUS_INSUFFICIENT_RESOURCES` without panicking or leaking a session.
    reset_out(&mut out);
    crate::rt::watch(0);
    let st_probe = ctrl(1, &buf, &mut out, &mut ret_len);
    let allocs = crate::rt::unwatch();
    if st_probe == STATUS_SUCCESS {
        let _ = ctrl(2, &buf, &mut out, &mut ret_len);
        for refuse in 1..=allocs {
            reset_out(&mut out);
            crate::rt::watch(refuse);
            let st_oom = ctrl(1, &buf, &mut out, &mut ret_len);
            crate::rt::unwatch();
            if st_oom == STATUS_SUCCESS {
                let _ = ctrl(2, &buf, &mut out, &mut ret_len);
            } else if st_oom != nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES {
                return Err("StartLogger under OOM returned unexpected status");
            }
        }
    }

    etw_proto_res?;
    crate::tracing::trace::per_consumer_delivery_test()?;

    if logger_id == 0 {
        return Err("NtTraceControl(StartLogger) returned zero logger ID");
    }
    if st_dup != STATUS_OBJECT_NAME_COLLISION {
        return Err("NtTraceControl(StartLogger) did not reject duplicate session name");
    }
    if st_query != STATUS_SUCCESS || queried_id != logger_id {
        return Err("NtTraceControl(QueryLogger) failed or returned mismatched logger ID");
    }
    if st_stop != STATUS_SUCCESS {
        return Err("NtTraceControl(StopLogger) failed");
    }
    if st_after_stop != STATUS_WMI_INSTANCE_NOT_FOUND {
        return Err("NtTraceControl(QueryLogger) still found stopped session");
    }
    Ok(())
}

/// A handle to a completion port can be waited on, as `win32kfull.sys`
/// does with a thread's input port in `MsgWaitForMultipleObjectsEx`. As
/// Windows 10 answers: the wait is satisfied while a packet is queued and
/// takes none, a wait for any of several handles names the port's place,
/// and a wait for all of them refuses a port with `STATUS_INVALID_HANDLE`,
/// alone or not, with a packet or without.
fn io_completion_wait() -> Result<(), &'static str> {
    use crate::syscall::nt::{
        NtCreateEvent, NtCreateIoCompletion, NtRemoveIoCompletion, NtSetIoCompletion,
        NtWaitForMultipleObjects, NtWaitForSingleObject,
    };
    use nk_ntabi::io::IO_STATUS_BLOCK;
    use nk_ntabi::ob::Handle;
    use nk_ntabi::status::{STATUS_INVALID_HANDLE, STATUS_SUCCESS, STATUS_TIMEOUT};
    const WAIT_ALL: u32 = 0;
    const WAIT_ANY: u32 = 1;
    let (mut port, mut event) = (Handle::NULL, Handle::NULL);
    // SAFETY: the handles are written to this stack.
    let made = unsafe {
        [
            NtCreateIoCompletion(&raw mut port, 0x001F_0003, core::ptr::null(), 0),
            NtCreateEvent(&raw mut event, 0x001F_0003, core::ptr::null(), 0, 0),
        ]
    };
    if made != [STATUS_SUCCESS; 2] {
        return Err("no completion port or event");
    }
    let no_wait = 0i64;
    let both = [event, port];
    // SAFETY: the port made above; the time limit is on this stack.
    let wait = || unsafe { NtWaitForSingleObject(port, 0, &raw const no_wait) };
    let several = |handles: &[Handle], wait_type: u32| {
        // SAFETY: the handles and the time limit are on the caller's stack.
        unsafe {
            NtWaitForMultipleObjects(
                handles.len() as u32,
                handles.as_ptr().cast(),
                wait_type,
                0,
                &raw const no_wait,
            )
        }
    };
    let post = || {
        // SAFETY: the port made above; a packet of plain numbers.
        unsafe {
            NtSetIoCompletion(
                port,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                STATUS_SUCCESS,
                5,
            )
        }
    };
    let remove = || {
        let (mut key, mut context) = (core::ptr::null_mut(), core::ptr::null_mut());
        // SAFETY: an all-zero `IO_STATUS_BLOCK` is valid.
        let mut iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
        // SAFETY: every pointer is to this stack; the port is the one made above.
        unsafe {
            NtRemoveIoCompletion(
                port,
                &raw mut key,
                &raw mut context,
                &raw mut iosb,
                &raw const no_wait,
            )
        }
    };
    let empty = [
        wait(),
        several(&both, WAIT_ANY),
        several(&[port], WAIT_ALL),
        several(&both, WAIT_ALL),
    ];
    let posted = [
        post(),
        post(),
        wait(),
        wait(),
        several(&both, WAIT_ANY),
        several(&[port], WAIT_ALL),
        remove(),
        wait(),
        remove(),
        wait(),
        remove(),
    ];
    // Concurrent handoff check: a packet arriving while a thread is blocked
    // in NtRemoveIoCompletion goes directly to that remover and must NOT
    // satisfy a concurrent wait on the port's handle.
    struct RaceCtx {
        port: Handle,
        remover_started: core::sync::atomic::AtomicBool,
        remover_status: core::sync::atomic::AtomicI32,
        remover_info: core::sync::atomic::AtomicUsize,
    }
    fn remover_fn(arg: usize) {
        let ctx = arg as *const RaceCtx;
        // SAFETY: `ctx` outlives this worker via `thread::settle`.
        let r = unsafe { &*ctx };
        let (mut key, mut apc) = (core::ptr::null_mut(), core::ptr::null_mut());
        // SAFETY: zeroed IO_STATUS_BLOCK is valid.
        let mut iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
        let wait_2s = -20_000_000i64;
        r.remover_started
            .store(true, core::sync::atomic::Ordering::Release);
        // SAFETY: `r.port` stays open until after `thread::settle`.
        let st = unsafe {
            NtRemoveIoCompletion(
                r.port,
                &raw mut key,
                &raw mut apc,
                &raw mut iosb,
                &raw const wait_2s,
            )
        };
        r.remover_info
            .store(iosb.Information, core::sync::atomic::Ordering::Release);
        r.remover_status
            .store(st, core::sync::atomic::Ordering::Release);
    }
    fn poster_fn(arg: usize) {
        let ctx = arg as *const RaceCtx;
        // SAFETY: `ctx` outlives this worker via `thread::settle`.
        let r = unsafe { &*ctx };
        // Give the handle waiter time to block on `port`.
        // SAFETY: 25 ms relative sleep.
        unsafe { crate::kcore::wait::wait(None, Some(-250_000)) };
        // SAFETY: `r.port` stays open until after `thread::settle`.
        let _ = unsafe {
            NtSetIoCompletion(
                r.port,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                STATUS_SUCCESS,
                0xBEEF,
            )
        };
    }
    let race = RaceCtx {
        port,
        remover_started: core::sync::atomic::AtomicBool::new(false),
        remover_status: core::sync::atomic::AtomicI32::new(-1),
        remover_info: core::sync::atomic::AtomicUsize::new(0),
    };
    let before_threads = crate::kcore::thread::count();
    crate::kcore::thread::create(
        remover_fn,
        (&raw const race).addr(),
        crate::kcore::thread::NORMAL_PRIORITY,
        crate::kcore::thread::ANYWHERE,
    )
    .map_err(|_| "could not spawn iocp remover")?;
    while !race
        .remover_started
        .load(core::sync::atomic::Ordering::Acquire)
    {
        // SAFETY: 1 ms sleep.
        unsafe { crate::kcore::wait::wait(None, Some(-10_000)) };
    }
    // Let remover block inside NtRemoveIoCompletion.
    // SAFETY: 25 ms sleep.
    unsafe { crate::kcore::wait::wait(None, Some(-250_000)) };
    crate::kcore::thread::create(
        poster_fn,
        (&raw const race).addr(),
        crate::kcore::thread::NORMAL_PRIORITY,
        crate::kcore::thread::ANYWHERE,
    )
    .map_err(|_| "could not spawn iocp poster")?;
    let wait_120ms = -1_200_000i64;
    // SAFETY: `port` is live; timeout is on stack.
    let handle_wait_st = unsafe { NtWaitForSingleObject(port, 0, &raw const wait_120ms) };
    crate::kcore::thread::settle(before_threads);
    let _ = handle::close(port.as_u64());
    let _ = handle::close(event.as_u64());
    if empty[..2] != [STATUS_TIMEOUT; 2] {
        return Err("an empty port did not leave a wait unsatisfied");
    }
    if empty[2..] != [STATUS_INVALID_HANDLE; 2] || posted[5] != STATUS_INVALID_HANDLE {
        return Err("a wait for all of its handles took a completion port");
    }
    if posted[..4] != [STATUS_SUCCESS; 4] || posted[4] != 1 {
        return Err("a queued packet did not satisfy every wait on the port, at its place");
    }
    if posted[6..]
        != [
            STATUS_SUCCESS,
            STATUS_SUCCESS,
            STATUS_SUCCESS,
            STATUS_TIMEOUT,
            STATUS_TIMEOUT,
        ]
    {
        return Err("the waits took a packet, or the port stayed signaled once empty");
    }
    if race
        .remover_status
        .load(core::sync::atomic::Ordering::Acquire)
        != STATUS_SUCCESS
        || race
            .remover_info
            .load(core::sync::atomic::Ordering::Acquire)
            != 0xBEEF
    {
        return Err("blocked NtRemoveIoCompletion did not receive handed-off packet");
    }
    if handle_wait_st != STATUS_TIMEOUT {
        return Err(
            "handle wait on completion port was spuriously satisfied by packet taken by blocked remover",
        );
    }
    Ok(())
}

/// A completion port with nothing queued ends `NtRemoveIoCompletion` and
/// `NtRemoveIoCompletionEx` with `STATUS_TIMEOUT`, which is not an error
/// status, and the batched one then counts one entry: what Windows 10
/// answers (`GetQueuedCompletionStatusEx` tells a timeout from a failure
/// by it). A queued packet is still removed with `STATUS_SUCCESS`.
fn io_completion_timeout() -> Result<(), &'static str> {
    use crate::io::completion::FileIoCompletionInformation;
    use crate::syscall::nt::{
        NtCreateIoCompletion, NtRemoveIoCompletion, NtRemoveIoCompletionEx, NtSetIoCompletion,
    };
    use nk_ntabi::UserVa;
    use nk_ntabi::io::IO_STATUS_BLOCK;
    use nk_ntabi::status::{STATUS_PENDING, STATUS_SUCCESS, STATUS_TIMEOUT};
    let mut port = nk_ntabi::ob::Handle::NULL;
    // SAFETY: the handle is written to this stack.
    if unsafe { NtCreateIoCompletion(&raw mut port, 0x001F_0003, core::ptr::null(), 0) }
        != STATUS_SUCCESS
    {
        return Err("no completion port");
    }
    let no_wait = 0i64;
    let mut entries = [FileIoCompletionInformation::ZERO; 4];
    let (mut key, mut context) = (core::ptr::null_mut(), core::ptr::null_mut());
    // SAFETY: an all-zero `IO_STATUS_BLOCK` is valid.
    let mut iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
    let mut counts = [0xAAAAu32; 2];
    // SAFETY: every pointer is to this stack; the port is the one made above.
    let statuses = unsafe {
        [
            NtRemoveIoCompletionEx(
                port,
                entries.as_mut_ptr().cast(),
                4,
                &raw mut counts[0],
                &raw const no_wait,
                0,
            ),
            NtRemoveIoCompletion(
                port,
                &raw mut key,
                &raw mut context,
                &raw mut iosb,
                &raw const no_wait,
            ),
            NtSetIoCompletion(
                port,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                STATUS_PENDING,
                5,
            ),
            NtRemoveIoCompletionEx(
                port,
                entries.as_mut_ptr().cast(),
                4,
                &raw mut counts[1],
                &raw const no_wait,
                0,
            ),
        ]
    };
    let _ = handle::close(port.as_u64());
    if statuses[0] != STATUS_TIMEOUT || counts[0] != 1 {
        return Err("NtRemoveIoCompletionEx on an empty port: not STATUS_TIMEOUT with one entry");
    }
    if statuses[1] != STATUS_TIMEOUT {
        return Err("NtRemoveIoCompletion on an empty port: not STATUS_TIMEOUT");
    }
    if statuses[2..] != [STATUS_SUCCESS; 2]
        || counts[1] != 1
        || entries[0].key_context != UserVa::NULL
        || entries[0].apc_context != UserVa::NULL
        || entries[0].status != STATUS_PENDING
        || entries[0].information != 5
    {
        return Err("a queued packet was not removed as it was set");
    }
    Ok(())
}

/// A receive on an ALPC port with nothing queued and no time to wait ends
/// with `STATUS_TIMEOUT`, which is not an error status, as on Windows 10.
fn alpc_receive_timeout() -> Result<(), &'static str> {
    use crate::syscall::nt::{NtAlpcCreatePort, NtAlpcSendWaitReceivePort};
    use nk_ntabi::status::{STATUS_SUCCESS, STATUS_TIMEOUT};
    let mut port = nk_ntabi::ob::Handle::NULL;
    // SAFETY: the handle is written to this stack; no name, no attributes.
    if unsafe { NtAlpcCreatePort(&raw mut port, core::ptr::null(), core::ptr::null()) }
        != STATUS_SUCCESS
    {
        return Err("no port");
    }
    let no_wait = 0i64;
    let mut message = [0u64; 64];
    let mut length = size_of_val(&message);
    // SAFETY: the buffer, its length and the timeout are on this stack.
    let received = unsafe {
        NtAlpcSendWaitReceivePort(
            port,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            message.as_mut_ptr().cast(),
            &raw mut length,
            core::ptr::null_mut(),
            &raw const no_wait,
        )
    };
    let _ = handle::close(port.as_u64());
    if received != STATUS_TIMEOUT {
        return Err("a receive on an empty port with no wait: not STATUS_TIMEOUT");
    }
    Ok(())
}

/// A connection that a driver asks for through `ZwAlpcConnectPort`
/// reaches the server as a connection request with
/// `LPC_KERNELMODE_MESSAGE` in its type: how a Windows server knows the
/// kernel from a process and lets it by without the checks it makes of a
/// process's token (`CoreMessaging.dll`'s registrar, asked by
/// `win32kbase.sys`). A server that listens the older way, with
/// `NtListenPort`, still takes it for a connection request.
fn alpc_driver_connect() -> Result<(), &'static str> {
    use crate::syscall::nt::{
        NtAlpcConnectPort, NtAlpcCreatePort, NtAlpcSendWaitReceivePort, NtListenPort,
    };
    use nk_ntabi::alpc::{LPC_CONNECTION_REQUEST, LPC_KERNELMODE_MESSAGE, PORT_MESSAGE};
    use nk_ntabi::io::UNICODE_STRING;
    use nk_ntabi::ob::{Handle, OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, OBJECT_ATTRIBUTES};
    use nk_ntabi::status::STATUS_SUCCESS;
    let name: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\NkDriverConnect"
        .encode_utf16()
        .collect();
    let name = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &raw const name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut server = Handle::NULL;
    // SAFETY: the handle, the name and the attributes are on this stack.
    if unsafe { NtAlpcCreatePort(&raw mut server, &raw const attributes, core::ptr::null()) }
        != STATUS_SUCCESS
    {
        return Err("no port");
    }
    // Ask without waiting for the answer: the request stays on the
    // server's port for this thread to receive.
    let ask = || {
        let mut client = Handle::NULL;
        // SAFETY: the handle and the name are on this stack; nothing else is given.
        let status = unsafe {
            NtAlpcConnectPort(
                &raw mut client,
                &raw const name,
                core::ptr::null(),
                core::ptr::null(),
                0,
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null(),
            )
        };
        (status, client)
    };
    let no_wait = 0i64;
    let mut message = [0u64; 64];
    let mut length = size_of_val(&message);
    let (asked, first) = ask();
    // SAFETY: the buffer, its length and the timeout are on this stack.
    let received = unsafe {
        NtAlpcSendWaitReceivePort(
            server,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            message.as_mut_ptr().cast(),
            &raw mut length,
            core::ptr::null_mut(),
            &raw const no_wait,
        )
    };
    // SAFETY: the buffer is larger than a header and aligned for one.
    let by_receive = unsafe { message.as_ptr().cast::<PORT_MESSAGE>().read() }.Type;
    let (asked_again, second) = ask();
    message = [0u64; 64];
    // SAFETY: the buffer holds the largest message of a port made with no attributes.
    let listened = unsafe { NtListenPort(server, message.as_mut_ptr().cast()) };
    // SAFETY: as above.
    let by_listen = unsafe { message.as_ptr().cast::<PORT_MESSAGE>().read() }.Type;
    for made in [first, second, server] {
        if !made.is_null() {
            let _ = handle::close(made.as_u64());
        }
    }
    if [asked, received, asked_again, listened] != [STATUS_SUCCESS; 4] {
        return Err("a driver's connection request was not made or not received");
    }
    for seen in [by_receive, by_listen] {
        if seen & 0xFF != LPC_CONNECTION_REQUEST {
            return Err("what the server received is not a connection request");
        }
        if seen & LPC_KERNELMODE_MESSAGE == 0 {
            return Err("a driver's connection request is not marked as the kernel's");
        }
    }
    Ok(())
}

/// What a wait completion packet may wait on, as Windows 10 answers it: a
/// waitable ALPC port and a job, as the thread pool of a server that waits
/// for its ports does (`CoreMessaging.dll`'s registrar), with nothing
/// signaled the packet is left waiting and can be cancelled; a mutant and
/// a completion port are refused as a bad third parameter, with the
/// caller's byte untouched.
fn wait_packet_targets() -> Result<(), &'static str> {
    use crate::syscall::nt::{
        NtAlpcCreatePort, NtAssociateWaitCompletionPacket, NtCancelWaitCompletionPacket,
        NtCreateIoCompletion, NtCreateJobObject, NtCreateMutant, NtCreateWaitCompletionPacket,
    };
    use nk_ntabi::alpc::{ALPC_PORFLG_WAITABLE_PORT, ALPC_PORT_ATTRIBUTES};
    use nk_ntabi::ob::Handle;
    use nk_ntabi::status::{STATUS_INVALID_PARAMETER_3, STATUS_SUCCESS};
    // SAFETY: all-zero port attributes are valid.
    let mut waitable: ALPC_PORT_ATTRIBUTES = unsafe { core::mem::zeroed() };
    waitable.Flags = ALPC_PORFLG_WAITABLE_PORT;
    waitable.MaxMessageLength = 0x200;
    let (mut port, mut job, mut mutant, mut completion) =
        (Handle::NULL, Handle::NULL, Handle::NULL, Handle::NULL);
    // SAFETY: handles written to this stack; no names.
    let created = unsafe {
        [
            NtAlpcCreatePort(&raw mut port, core::ptr::null(), &raw const waitable),
            NtCreateJobObject(&raw mut job, 0x001F_001F, core::ptr::null()),
            NtCreateMutant(&raw mut mutant, 0x001F_0001, core::ptr::null(), 0),
            NtCreateIoCompletion(&raw mut completion, 0x001F_0003, core::ptr::null(), 0),
        ]
    };
    // The packet's association with `target`: its status, the caller's
    // byte, and the status of the cancel that follows.
    let associate = |target: Handle| {
        let mut packet = Handle::NULL;
        let mut already = 0xEEu8;
        // SAFETY: the handle and the byte are on this stack.
        let statuses = unsafe {
            let made =
                NtCreateWaitCompletionPacket(&raw mut packet, 0x001F_0001, core::ptr::null());
            let associated = NtAssociateWaitCompletionPacket(
                packet,
                completion,
                target,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                STATUS_SUCCESS,
                0,
                &raw mut already,
            );
            (made, associated, NtCancelWaitCompletionPacket(packet, 0))
        };
        if !packet.is_null() {
            let _ = handle::close(packet.as_u64());
        }
        (statuses, already)
    };
    let results = [port, job, mutant, completion].map(associate);
    for made in [port, job, mutant, completion] {
        if !made.is_null() {
            let _ = handle::close(made.as_u64());
        }
    }
    if created != [STATUS_SUCCESS; 4] {
        return Err("a port, a job, a mutant or a completion port could not be made");
    }
    let waiting = ((STATUS_SUCCESS, STATUS_SUCCESS, STATUS_SUCCESS), 0u8);
    if results[0] != waiting {
        return Err("a wait packet was not left waiting on a waitable ALPC port");
    }
    if results[1] != waiting {
        return Err("a wait packet was not left waiting on a job");
    }
    for refused in &results[2..] {
        if refused.0.0 != STATUS_SUCCESS
            || refused.0.1 != STATUS_INVALID_PARAMETER_3
            || refused.1 != 0xEE
        {
            return Err("a mutant or a completion port was not refused as the third parameter");
        }
    }
    Ok(())
}

/// Regression tests for Commit 1:
/// - `NtAssociateWaitCompletionPacket` must reject `MUTANT_TYPE`;
/// - `KeGenericCallDpc` at `DISPATCH_LEVEL` must run callbacks at `DISPATCH_LEVEL`
///   with no `Rank::Ipi` held;
/// - `KeRemoveQueue` with `i64::MIN` timeout must not overflow;
/// - Rapid `KeSetTimerEx` + `KeCancelTimer` re-arming settles cleanly.
fn ke_sync_audit() -> Result<(), &'static str> {
    use crate::kcore::exports::{KeCancelTimer, KeInitializeTimer, KeSetTimerEx};
    use crate::kcore::exports::{KeGenericCallDpc, KeSignalCallDpcDone};
    use crate::kcore::exports::{KeInitializeQueue, KeInsertQueue, KeRemoveQueue};
    use crate::syscall::nt::{
        NtAssociateWaitCompletionPacket, NtCreateIoCompletion, NtCreateMutant,
        NtCreateWaitCompletionPacket,
    };
    use nk_ntabi::ke::{KDPC, KQUEUE, KTIMER, LIST_ENTRY};
    use nk_ntabi::status::{STATUS_INVALID_PARAMETER_3, STATUS_SUCCESS};

    // 1. signaled Mutant must be rejected by NtAssociateWaitCompletionPacket.
    let mut h_mutant = nk_ntabi::ob::Handle::NULL;
    let mut h_iocp = nk_ntabi::ob::Handle::NULL;
    let mut h_wcp = nk_ntabi::ob::Handle::NULL;
    // SAFETY: local output handles in kernel mode.
    let st_m = unsafe { NtCreateMutant(&raw mut h_mutant, 0x001F_0001, core::ptr::null(), 0) };
    // SAFETY: local output handle in kernel mode.
    let st_i = unsafe { NtCreateIoCompletion(&raw mut h_iocp, 0x001F_0003, core::ptr::null(), 0) };
    // SAFETY: local output handle in kernel mode.
    let st_w =
        unsafe { NtCreateWaitCompletionPacket(&raw mut h_wcp, 0x001F_0001, core::ptr::null()) };
    if st_m != STATUS_SUCCESS || st_i != STATUS_SUCCESS || st_w != STATUS_SUCCESS {
        if !h_wcp.is_null() {
            let _ = handle::close(h_wcp.as_u64());
        }
        if !h_iocp.is_null() {
            let _ = handle::close(h_iocp.as_u64());
        }
        if !h_mutant.is_null() {
            let _ = handle::close(h_mutant.as_u64());
        }
        return Err("failed to create handles for WCP mutant regression test");
    }
    let mut already: u8 = 0;
    // SAFETY: valid handles and local output byte.
    let st_assoc = unsafe {
        NtAssociateWaitCompletionPacket(
            h_wcp,
            h_iocp,
            h_mutant,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            STATUS_SUCCESS,
            0,
            &raw mut already,
        )
    };
    let _ = handle::close(h_wcp.as_u64());
    let _ = handle::close(h_iocp.as_u64());
    let _ = handle::close(h_mutant.as_u64());
    if st_assoc != STATUS_INVALID_PARAMETER_3 {
        return Err("NtAssociateWaitCompletionPacket did not reject MUTANT_TYPE");
    }

    // 2. KeGenericCallDpc at DISPATCH_LEVEL must execute callbacks at DISPATCH_LEVEL.
    struct GenericDpcCtx {
        bad_irql: AtomicBool,
        ev: KEVENT,
    }
    /// # Safety
    /// Called as a `KeGenericCallDpc` routine with `ctx` pointing to a live
    /// `GenericDpcCtx` and `arg1` pointing to the broadcast `done` counter.
    unsafe extern "C" fn check_generic_dpc(
        _dpc: *mut KDPC,
        ctx: *mut c_void,
        arg1: *mut c_void,
        _arg2: *mut c_void,
    ) {
        // SAFETY: `ctx` points to `GenericDpcCtx` pinned on caller stack.
        let c = unsafe { &*ctx.cast::<GenericDpcCtx>() };
        if irql::current() != irql::DISPATCH_LEVEL {
            c.bad_irql.store(true, Ordering::Release);
        }
        // Signaling a `KEVENT` takes `ObjectLock (Rank 11)` — would bugcheck
        // under `Rank::Ipi (200)` or at `IPI_LEVEL (14)`.
        // SAFETY: `c.ev` is an initialized `KEVENT`.
        unsafe {
            crate::kcore::wait::set_event_raw((&raw const c.ev).cast_mut(), 0);
            KeSignalCallDpcDone(arg1);
        }
    }
    let mut ctx = GenericDpcCtx {
        bad_irql: AtomicBool::new(false),
        // SAFETY: `KEVENT` is initialized immediately below by `KeInitializeEvent`.
        ev: unsafe { core::mem::zeroed() },
    };
    // SAFETY: local `KEVENT`.
    unsafe {
        crate::kcore::wait::init_event_raw(
            &raw mut ctx.ev,
            crate::kcore::EventKind::Notification,
            false,
        )
    };
    let old = crate::kcore::exports::KfRaiseIrql(irql::DISPATCH_LEVEL);
    // SAFETY: valid DPC callback and pinned context.
    unsafe { KeGenericCallDpc(Some(check_generic_dpc), (&raw mut ctx).cast()) };
    crate::kcore::exports::KeLowerIrql(old);
    if ctx.bad_irql.load(Ordering::Acquire) {
        return Err("KeGenericCallDpc at DISPATCH_LEVEL did not run callback at DISPATCH_LEVEL");
    }

    // 3. KeRemoveQueue with `i64::MIN` timeout must not overflow.
    let mut q = core::mem::MaybeUninit::<KQUEUE>::zeroed();
    let mut item = LIST_ENTRY {
        Flink: core::ptr::null_mut(),
        Blink: core::ptr::null_mut(),
    };
    // SAFETY: local `KQUEUE` and `LIST_ENTRY`.
    unsafe { KeInitializeQueue(q.as_mut_ptr(), 1) };
    struct QueuePush {
        q: usize,
        entry: usize,
    }
    fn push_later(arg: usize) {
        // SAFETY: `QueuePush` lives on `ke_sync_audit` stack until joined.
        let p = unsafe { &*(arg as *const QueuePush) };
        time::stall(5_000);
        // SAFETY: valid queue and entry pointers.
        unsafe {
            KeInsertQueue(p.q as *mut KQUEUE, p.entry as *mut LIST_ENTRY);
        }
    }
    let push_ctx = QueuePush {
        q: q.as_mut_ptr().addr(),
        entry: (&raw mut item).addr(),
    };
    let pusher = thread::create_referenced(
        push_later,
        (&raw const push_ctx).addr(),
        thread::NORMAL_PRIORITY,
        smp::online_group(0),
    )
    .map_err(|_| "failed to spawn queue pusher thread")?;
    let inf_timeout: i64 = i64::MIN;
    // SAFETY: `q` is initialized and `inf_timeout` is valid.
    let got = unsafe { KeRemoveQueue(q.as_mut_ptr(), KERNEL_MODE, &raw const inf_timeout) };
    // SAFETY: `pusher` is a live `Thread`.
    unsafe {
        wait::wait(Some(pusher.cast()), None);
        ObfDereferenceObject(pusher.cast());
        let _ = crate::kcore::exports::KeRundownQueue(q.as_mut_ptr());
    }
    if got != &raw mut item {
        return Err("KeRemoveQueue(i64::MIN) did not return queued item");
    }

    // 4. repeated short-due `KeSetTimerEx` + `KeCancelTimer` must settle cleanly.
    let mut t = core::mem::MaybeUninit::<KTIMER>::zeroed();
    // SAFETY: local `KTIMER`.
    unsafe {
        KeInitializeTimer(t.as_mut_ptr());
        for _ in 0..32 {
            let _ = KeSetTimerEx(t.as_mut_ptr(), -10_000, 0, core::ptr::null_mut());
            let _ = KeCancelTimer(t.as_mut_ptr());
        }
    }

    // 5. Ring 1 Audit: `KeExpandKernelStackAndCalloutEx` in-place path must
    //    invoke the callback through `seh::call` (`thread::in_driver_call()`).
    {
        static SAW_DRIVER_CALL: AtomicBool = AtomicBool::new(false);
        /// # Safety
        /// Invoked by `KeExpandKernelStackAndCalloutEx` on the test thread.
        unsafe extern "C" fn in_place_cb(_param: *mut c_void) {
            SAW_DRIVER_CALL.store(thread::in_driver_call(), Ordering::Release);
        }
        SAW_DRIVER_CALL.store(false, Ordering::Release);
        // SAFETY: valid callout function pointer; small 64-byte request takes the in-place path.
        let st_exp = unsafe {
            crate::kcore::expand::expand_and_callout_ex(
                in_place_cb,
                core::ptr::null_mut(),
                64,
                0,
                core::ptr::null_mut(),
            )
        };
        if st_exp != 0 || !SAW_DRIVER_CALL.load(Ordering::Acquire) {
            return Err("KeExpandKernelStackAndCalloutEx in-place path bypassed seh::call");
        }
    }

    // 6. Ring 1 Audit: `apc::rundown` must run down undelivered special kernel
    //    APCs (including `IopCompleteRequest`) when a thread exits in a guarded
    //    region, without bugchecking on null `NormalContext` or leaking the IRP.
    {
        use crate::io::exports::{
            IoBuildDeviceIoControlRequest, IofCallDriver, IofCompleteRequest,
        };
        use crate::kcore::seh::DriverFn;
        use nk_ntabi::io::{
            DRIVER_DISPATCH, IO_STATUS_BLOCK, IRP, IRP_MJ_DEVICE_CONTROL, SL_PENDING_RETURNED,
        };
        use nk_ntabi::status::{NTSTATUS, STATUS_PENDING, STATUS_SUCCESS};

        struct RundownCtx {
            dev: AtomicPtr<DEVICE_OBJECT>,
            irp: AtomicPtr<IRP>,
            ready: KEVENT,
            completed: KEVENT,
            iosb: IO_STATUS_BLOCK,
        }
        static RUNDOWN_CTX: AtomicPtr<RundownCtx> = AtomicPtr::new(core::ptr::null_mut());

        /// # Safety
        /// Dispatch routine for the temporary test device.
        unsafe extern "C" fn pend_dispatch(_dev: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
            // SAFETY: `irp` is a live dispatched IRP.
            unsafe { (*(*irp).CurrentStackLocation).Control |= SL_PENDING_RETURNED };
            let ptr = RUNDOWN_CTX.load(Ordering::Acquire);
            if !ptr.is_null() {
                // SAFETY: `ptr` points to live `RundownCtx`.
                let ctx = unsafe { &*ptr };
                ctx.irp.store(irp, Ordering::Release);
                // SAFETY: `ready` is initialized.
                unsafe { wait::set_event_raw((&raw const ctx.ready).cast_mut(), 0) };
            }
            STATUS_PENDING
        }

        fn exiting_in_guarded_region(arg: usize) {
            // SAFETY: `arg` points to live `RundownCtx`.
            let ctx = unsafe { &*(arg as *const RundownCtx) };
            // Enter guarded region so `IopCompleteRequest` special kernel APC
            // cannot be delivered before thread exit and must be run down.
            crate::kcore::apc::enter_guarded_region();
            // SAFETY: valid device and IOSB pointers.
            let irp = unsafe {
                IoBuildDeviceIoControlRequest(
                    0x0022_2004,
                    ctx.dev.load(Ordering::Acquire),
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    0,
                    core::ptr::null_mut(),
                    (&raw const ctx.iosb).cast_mut(),
                )
            };
            if !irp.is_null() {
                // SAFETY: valid device and freshly built IRP.
                let _ = unsafe { IofCallDriver(ctx.dev.load(Ordering::Acquire), irp) };
            }
            // SAFETY: wait until main thread calls `IofCompleteRequest` (which
            // queues `IopCompleteRequest` while guarded region blocks delivery).
            unsafe { wait::wait(Some((&raw const ctx.completed).cast_mut().cast()), None) };
            // Leave the guarded region so the deferred `IopCompleteRequest`
            // special kernel APC executes cleanly before thread exit.
            crate::kcore::apc::leave_guarded_region();
        }

        // SAFETY: zero-initialized plain ABI `DRIVER_OBJECT`.
        let mut drv = unsafe { core::mem::zeroed::<DRIVER_OBJECT>() };
        drv.MajorFunction[IRP_MJ_DEVICE_CONTROL as usize] =
            DriverFn::some(pend_dispatch as DRIVER_DISPATCH);
        let mut dev: *mut DEVICE_OBJECT = core::ptr::null_mut();
        // SAFETY: `drv` outlives `dev`.
        let st_d =
            unsafe { IoCreateDevice(&raw mut drv, 0, core::ptr::null(), 0x22, 0, 0, &raw mut dev) };
        if st_d != STATUS_SUCCESS || dev.is_null() {
            return Err("apc-rundown: IoCreateDevice failed");
        }
        // SAFETY: `dev` is live.
        unsafe { (*dev).Flags.fetch_and(!0x80, Ordering::AcqRel) };

        let mut rctx = RundownCtx {
            dev: AtomicPtr::new(dev),
            irp: AtomicPtr::new(core::ptr::null_mut()),
            // SAFETY: initialized via `init_event_raw` below.
            ready: unsafe { core::mem::zeroed() },
            // SAFETY: initialized via `init_event_raw` below.
            completed: unsafe { core::mem::zeroed() },
            iosb: IO_STATUS_BLOCK {
                Status: STATUS_PENDING,
                Information: 0,
            },
        };
        // SAFETY: initializing local `KEVENT` fields.
        unsafe {
            wait::init_event_raw(
                &raw mut rctx.ready,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut rctx.completed,
                crate::kcore::EventKind::Notification,
                false,
            );
        }
        RUNDOWN_CTX.store(&raw mut rctx, Ordering::Release);
        let before = thread::count();
        let spawned = thread::create(
            exiting_in_guarded_region,
            (&raw const rctx).addr(),
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        );
        if spawned.is_ok() {
            // SAFETY: wait for worker to pend IRP.
            unsafe { wait::wait(Some((&raw mut rctx.ready).cast()), None) };
            let irp = rctx.irp.load(Ordering::Acquire);
            if !irp.is_null() {
                // SAFETY: completing our pended test IRP.
                unsafe {
                    (*irp).IoStatus.Status = STATUS_SUCCESS;
                    (*irp).IoStatus.Information = 0x42;
                    IofCompleteRequest(irp, 0);
                }
            }
            // SAFETY: let worker exit while guarded region still holds the APC.
            unsafe { wait::set_event_raw(&raw mut rctx.completed, 0) };
            while thread::count() != before {
                thread::yield_now();
            }
        }
        RUNDOWN_CTX.store(core::ptr::null_mut(), Ordering::Release);
        // SAFETY: `dev` is no longer in use after worker exited.
        unsafe { IoDeleteDevice(dev) };
        if spawned.is_err() {
            return Err("apc-rundown: failed to spawn worker");
        }
        if rctx.iosb.Status != STATUS_SUCCESS || rctx.iosb.Information != 0x42 {
            return Err("apc-rundown: IopCompleteRequest rundown did not complete IRP");
        }
    }

    // 7. Ring 1 Audit: immediate `KeSetTimerEx` (`due <= now`) must queue its
    //    DPC BEFORE waking waiters so a woken waiter never races `fire(dpc)`.
    {
        use crate::kcore::exports::KeInitializeDpc;
        use nk_ntabi::ke::KDPC;

        static DPC_RAN: AtomicBool = AtomicBool::new(false);
        /// # Safety
        /// Deferred routine invoked by immediate `KeSetTimerEx` expiry.
        unsafe extern "C" fn imm_dpc(
            _dpc: *mut KDPC,
            _ctx: *mut c_void,
            _a1: *mut c_void,
            _a2: *mut c_void,
        ) {
            DPC_RAN.store(true, Ordering::Release);
        }

        let mut tm = core::mem::MaybeUninit::<KTIMER>::zeroed();
        let mut dpc = core::mem::MaybeUninit::<KDPC>::zeroed();
        // SAFETY: local `KTIMER` and `KDPC` outlive `dpc::flush`.
        unsafe {
            KeInitializeTimer(tm.as_mut_ptr());
            KeInitializeDpc(dpc.as_mut_ptr(), Some(imm_dpc), core::ptr::null_mut());
            for _ in 0..16 {
                DPC_RAN.store(false, Ordering::Release);
                // Due time 0 is in the past -> immediate expiry path.
                let _ = KeSetTimerEx(tm.as_mut_ptr(), 0, 0, dpc.as_mut_ptr());
                crate::kcore::dpc::flush();
                if !DPC_RAN.load(Ordering::Acquire) {
                    return Err("immediate KeSetTimerEx did not fire its DPC");
                }
            }
        }
    }

    // 8. Ring 1 Audit: `ExBlockOnAddressPushLock` timeout racing single-waiter
    //    `ExUnblockOnAddressPushLockEx(lock, 1)` must forward the wake so a
    //    second waiter on the same address lock is never stranded.
    {
        use crate::executive::exports::{ExBlockOnAddressPushLock, ExUnblockOnAddressPushLockEx};
        use nk_ntabi::ex::EX_PUSH_LOCK;

        struct AddrRaceCtx {
            lock: EX_PUSH_LOCK,
            val: AtomicU32,
            w1_entered: AtomicBool,
            w2_entered: AtomicBool,
            w1_status: AtomicU32,
            w2_status: AtomicU32,
        }

        fn w1_timed(arg: usize) {
            // SAFETY: `arg` points to live `AddrRaceCtx`.
            let ctx = unsafe { &*(arg as *const AddrRaceCtx) };
            let expected = 0u32;
            let timeout: i64 = -10_000; // expires on next tick
            ctx.w1_entered.store(true, Ordering::Release);
            // SAFETY: valid address-wait pointers.
            let st = unsafe {
                ExBlockOnAddressPushLock(
                    (&raw const ctx.lock).cast_mut(),
                    (&raw const ctx.val).cast_mut().cast(),
                    (&raw const expected).cast_mut().cast(),
                    4,
                    &raw const timeout,
                )
            };
            ctx.w1_status.store(st.cast_unsigned(), Ordering::Release);
        }

        fn w2_blocking(arg: usize) {
            // SAFETY: `arg` points to live `AddrRaceCtx`.
            let ctx = unsafe { &*(arg as *const AddrRaceCtx) };
            let expected = 0u32;
            let timeout: i64 = -2_000_000; // 200 ms safety timeout
            ctx.w2_entered.store(true, Ordering::Release);
            // SAFETY: valid address-wait pointers.
            let st = unsafe {
                ExBlockOnAddressPushLock(
                    (&raw const ctx.lock).cast_mut(),
                    (&raw const ctx.val).cast_mut().cast(),
                    (&raw const expected).cast_mut().cast(),
                    4,
                    &raw const timeout,
                )
            };
            ctx.w2_status.store(st.cast_unsigned(), Ordering::Release);
        }

        for _ in 0..8 {
            let ctx = AddrRaceCtx {
                lock: EX_PUSH_LOCK::new(0),
                val: AtomicU32::new(0),
                w1_entered: AtomicBool::new(false),
                w2_entered: AtomicBool::new(false),
                w1_status: AtomicU32::new(u32::MAX),
                w2_status: AtomicU32::new(u32::MAX),
            };
            let before = thread::count();
            let t1 = thread::create(
                w1_timed,
                (&raw const ctx).addr(),
                thread::NORMAL_PRIORITY,
                thread::ANYWHERE,
            );
            let t2 = thread::create(
                w2_blocking,
                (&raw const ctx).addr(),
                thread::NORMAL_PRIORITY,
                thread::ANYWHERE,
            );
            if t1.is_ok() && t2.is_ok() {
                while !ctx.w1_entered.load(Ordering::Acquire)
                    || !ctx.w2_entered.load(Ordering::Acquire)
                {
                    thread::yield_now();
                }
                // Wait until W1's timeout tick approaches, then issue one
                // single-waiter unblock. Either W1 receives `STATUS_SUCCESS`
                // (legitimately consuming the wake) or W1 times out and MUST
                // forward any stolen wake so W2 receives `STATUS_SUCCESS`.
                time::stall(15_000);
                // SAFETY: valid live `EX_PUSH_LOCK`.
                unsafe { ExUnblockOnAddressPushLockEx((&raw const ctx.lock).cast_mut(), 1) };
                while ctx.w1_status.load(Ordering::Acquire) == u32::MAX {
                    thread::yield_now();
                }
                let s1 = ctx.w1_status.load(Ordering::Acquire);
                if s1 == 0 {
                    // W1 consumed the single wake; wake W2 so it does not wait 200 ms.
                    // SAFETY: valid live `EX_PUSH_LOCK`.
                    unsafe { ExUnblockOnAddressPushLockEx((&raw const ctx.lock).cast_mut(), 0) };
                }
                while thread::count() != before {
                    thread::yield_now();
                }
                let s2 = ctx.w2_status.load(Ordering::Acquire);
                if s1 != 0 && s2 != 0 {
                    return Err("ExBlockOnAddressPushLock timeout stole single-waiter unblock");
                }
            } else {
                // SAFETY: wake any started waiter before returning.
                unsafe { ExUnblockOnAddressPushLockEx((&raw const ctx.lock).cast_mut(), 0) };
                while thread::count() != before {
                    thread::yield_now();
                }
                return Err("addr-pushlock-race: failed to spawn workers");
            }
        }
    }

    // 9. Audit Finding 1: `KQUEUE` with `MaximumCount = 1` must release a
    //    concurrency slot when an active worker blocks in a wait so a waiting
    //    second worker immediately dequeues the next item.
    {
        use crate::kcore::exports::{
            KeInitializeQueue, KeInsertQueue, KeRemoveQueue, KeRundownQueue,
        };
        use nk_ntabi::io::KERNEL_MODE;
        use nk_ntabi::ke::{KQUEUE, LIST_ENTRY};

        struct KqCtx {
            q: KQUEUE,
            w1_started: KEVENT,
            release_w1: KEVENT,
            w2_done: KEVENT,
            w2_ran: AtomicBool,
            item1: LIST_ENTRY,
            item2: LIST_ENTRY,
        }

        fn kq_worker1(arg: usize) {
            // SAFETY: `arg` points to live `KqCtx` until both workers join.
            let ctx = unsafe { &*(arg as *const KqCtx) };
            // SAFETY: `ctx.q` is an initialized `KQUEUE`.
            let _ = unsafe {
                KeRemoveQueue(
                    (&raw const ctx.q).cast_mut(),
                    KERNEL_MODE,
                    core::ptr::null(),
                )
            };
            // SAFETY: `w1_started` is initialized.
            unsafe { wait::set_event_raw((&raw const ctx.w1_started).cast_mut(), 0) };
            // Block on an unrelated event while still associated with `ctx.q`.
            // SAFETY: `release_w1` is initialized.
            unsafe { wait::wait(Some((&raw const ctx.release_w1).cast_mut().cast()), None) };
        }

        fn kq_worker2(arg: usize) {
            // SAFETY: `arg` points to live `KqCtx` until both workers join.
            let ctx = unsafe { &*(arg as *const KqCtx) };
            let timeout = -2_000_000i64; // 200 ms
            // SAFETY: `ctx.q` is an initialized `KQUEUE`.
            let res = unsafe {
                KeRemoveQueue(
                    (&raw const ctx.q).cast_mut(),
                    KERNEL_MODE,
                    &raw const timeout,
                )
            };
            if res == (&raw const ctx.item2).cast_mut() {
                ctx.w2_ran.store(true, Ordering::Release);
            }
            // SAFETY: `w2_done` is initialized.
            unsafe { wait::set_event_raw((&raw const ctx.w2_done).cast_mut(), 0) };
        }

        let mut ctx = KqCtx {
            // SAFETY: initialized via `KeInitializeQueue` below.
            q: unsafe { core::mem::zeroed() },
            // SAFETY: initialized via `init_event_raw` below.
            w1_started: unsafe { core::mem::zeroed() },
            // SAFETY: initialized via `init_event_raw` below.
            release_w1: unsafe { core::mem::zeroed() },
            // SAFETY: initialized via `init_event_raw` below.
            w2_done: unsafe { core::mem::zeroed() },
            w2_ran: AtomicBool::new(false),
            item1: LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
            item2: LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
        };
        // SAFETY: initializing local `KQUEUE` and `KEVENT` fields.
        unsafe {
            KeInitializeQueue(&raw mut ctx.q, 1);
            wait::init_event_raw(
                &raw mut ctx.w1_started,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut ctx.release_w1,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut ctx.w2_done,
                crate::kcore::EventKind::Notification,
                false,
            );
            KeInsertQueue(&raw mut ctx.q, &raw mut ctx.item1);
        }
        let before = thread::count();
        let t1 = thread::create(
            kq_worker1,
            (&raw const ctx).addr(),
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        );
        let mut ok = false;
        if t1.is_ok() {
            // SAFETY: wait for worker 1 to take `item1` before spawning worker 2
            // so parallel wake-burst placement cannot let worker 2 steal `item1`.
            unsafe { wait::wait(Some((&raw mut ctx.w1_started).cast()), None) };
            let t2 = thread::create(
                kq_worker2,
                (&raw const ctx).addr(),
                thread::NORMAL_PRIORITY,
                thread::ANYWHERE,
            );
            if t2.is_ok() {
                wait::delay(-200_000); // 20 ms so worker 1 is blocked on `release_w1`
                // SAFETY: insert `item2` while worker 1 is blocked.
                unsafe { KeInsertQueue(&raw mut ctx.q, &raw mut ctx.item2) };
                // SAFETY: wait for worker 2 to finish (bounded by its 200 ms timeout).
                unsafe { wait::wait(Some((&raw mut ctx.w2_done).cast()), None) };
                ok = ctx.w2_ran.load(Ordering::Acquire);
            }
        }
        // SAFETY: release worker 1 and wait for both threads to exit before rundown.
        unsafe { wait::set_event_raw(&raw mut ctx.release_w1, 0) };
        while thread::count() != before {
            thread::yield_now();
        }
        // SAFETY: `ctx.q` has no active workers now.
        let _ = unsafe { KeRundownQueue(&raw mut ctx.q) };
        if !ok {
            return Err("KQUEUE MaximumCount=1 did not wake worker 2 when worker 1 blocked");
        }
    }

    // 10. Audit Finding 1: `IoCompletion` with `concurrency = 1` must throttle
    //     a second worker while worker 1 is actively running, then wake worker 2
    //     immediately once worker 1 blocks in a wait.
    {
        use crate::syscall::nt::{
            NtClose, NtCreateIoCompletion, NtRemoveIoCompletion, NtSetIoCompletion,
        };
        use nk_ntabi::io::IO_STATUS_BLOCK;
        use nk_ntabi::ob::Handle;
        use nk_ntabi::status::STATUS_SUCCESS;

        struct IocpCtx {
            port: Handle,
            w1_running: AtomicBool,
            w1_go_block: AtomicBool,
            release_w1: KEVENT,
            w2_done: KEVENT,
            w2_got: AtomicBool,
        }

        fn iocp_worker1(arg: usize) {
            // SAFETY: `arg` points to live `IocpCtx` until both workers join.
            let ctx = unsafe { &*(arg as *const IocpCtx) };
            let (mut key, mut apc) = (core::ptr::null_mut(), core::ptr::null_mut());
            let mut iosb = IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            // SAFETY: valid handle and stack output buffers.
            let _ = unsafe {
                NtRemoveIoCompletion(
                    ctx.port,
                    &raw mut key,
                    &raw mut apc,
                    &raw mut iosb,
                    core::ptr::null(),
                )
            };
            ctx.w1_running.store(true, Ordering::Release);
            while !ctx.w1_go_block.load(Ordering::Acquire) {
                thread::yield_now();
            }
            // Now block on an unrelated event so `IoCompletion` releases the concurrency slot.
            // SAFETY: `release_w1` is initialized.
            unsafe { wait::wait(Some((&raw const ctx.release_w1).cast_mut().cast()), None) };
        }

        fn iocp_worker2(arg: usize) {
            // SAFETY: `arg` points to live `IocpCtx` until both workers join.
            let ctx = unsafe { &*(arg as *const IocpCtx) };
            let (mut key, mut apc) = (core::ptr::null_mut(), core::ptr::null_mut());
            let mut iosb = IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            let timeout = -2_000_000i64; // 200 ms
            // SAFETY: valid handle and stack output buffers.
            let st = unsafe {
                NtRemoveIoCompletion(
                    ctx.port,
                    &raw mut key,
                    &raw mut apc,
                    &raw mut iosb,
                    &raw const timeout,
                )
            };
            if st == STATUS_SUCCESS {
                ctx.w2_got.store(true, Ordering::Release);
            }
            // SAFETY: `w2_done` is initialized.
            unsafe { wait::set_event_raw((&raw const ctx.w2_done).cast_mut(), 0) };
        }

        let mut port = Handle::NULL;
        // SAFETY: valid kernel handle out-pointer.
        let st_c =
            unsafe { NtCreateIoCompletion(&raw mut port, 0x001F_0003, core::ptr::null(), 1) };
        if st_c != STATUS_SUCCESS || port.is_null() {
            return Err("iocp-concurrency: NtCreateIoCompletion failed");
        }
        // Post first packet so worker 1 takes the sole concurrency slot immediately.
        // SAFETY: valid port handle.
        let _ = unsafe {
            NtSetIoCompletion(
                port,
                core::ptr::with_exposed_provenance_mut(1),
                core::ptr::null_mut(),
                STATUS_SUCCESS,
                1,
            )
        };
        let mut ctx = IocpCtx {
            port,
            w1_running: AtomicBool::new(false),
            w1_go_block: AtomicBool::new(false),
            // SAFETY: initialized via `init_event_raw` below.
            release_w1: unsafe { core::mem::zeroed() },
            // SAFETY: initialized via `init_event_raw` below.
            w2_done: unsafe { core::mem::zeroed() },
            w2_got: AtomicBool::new(false),
        };
        // SAFETY: initializing local `KEVENT`s.
        unsafe {
            wait::init_event_raw(
                &raw mut ctx.release_w1,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut ctx.w2_done,
                crate::kcore::EventKind::Notification,
                false,
            );
        }
        let before = thread::count();
        let t1 = thread::create(
            iocp_worker1,
            (&raw const ctx).addr(),
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        );
        let mut throttled = false;
        let mut woke_on_block = false;
        if t1.is_ok() {
            while !ctx.w1_running.load(Ordering::Acquire) {
                thread::yield_now();
            }
            // Start worker 2 and post packet 2 while worker 1 is actively running.
            let t2 = thread::create(
                iocp_worker2,
                (&raw const ctx).addr(),
                thread::NORMAL_PRIORITY,
                thread::ANYWHERE,
            );
            // SAFETY: valid port handle.
            let _ = unsafe {
                NtSetIoCompletion(
                    port,
                    core::ptr::with_exposed_provenance_mut(2),
                    core::ptr::null_mut(),
                    STATUS_SUCCESS,
                    2,
                )
            };
            if t2.is_ok() {
                wait::delay(-250_000); // 25 ms: worker 2 must remain throttled
                throttled = !ctx.w2_got.load(Ordering::Acquire);
                ctx.w1_go_block.store(true, Ordering::Release);
                // SAFETY: wait for worker 2 to wake and receive packet 2.
                unsafe { wait::wait(Some((&raw mut ctx.w2_done).cast()), None) };
                woke_on_block = ctx.w2_got.load(Ordering::Acquire);
            }
        }
        ctx.w1_go_block.store(true, Ordering::Release);
        // SAFETY: release worker 1 and wait for both threads to exit.
        unsafe { wait::set_event_raw(&raw mut ctx.release_w1, 0) };
        while thread::count() != before {
            thread::yield_now();
        }
        let _ = NtClose(port);
        if !throttled {
            return Err("IoCompletion concurrency=1 did not throttle worker 2 while worker 1 ran");
        }
        if !woke_on_block {
            return Err("IoCompletion concurrency=1 did not wake worker 2 when worker 1 blocked");
        }
    }

    // 11. Audit Finding 5: per-thread cycle accounting, process/thread
    // KernelTime accounting, and wake-burst distinct idle-CPU placement.
    {
        use crate::kcore::exports::KeQueryTotalCycleTimeThread;
        use crate::kcore::{pcr, smp, time};
        use crate::syscall::nt::{NtQueryInformationProcess, NtQueryInformationThread};
        use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
        use nk_ntabi::ke::KEVENT;
        use nk_ntabi::ob::Handle;
        use nk_ntabi::status::STATUS_SUCCESS;

        // 11a. Sleeping thread's `KeQueryTotalCycleTimeThread` must stay constant
        // across a stall (not return the global timestamp counter).
        struct SleepCycleCtx {
            sleeping: AtomicBool,
            // SAFETY: initialized via `init_event_raw`.
            wake: KEVENT,
            thread_ptr: AtomicUsize,
        }
        fn sleep_cycle_worker(arg: usize) {
            // SAFETY: `arg` points to stack-pinned `SleepCycleCtx` live until join.
            let ctx = unsafe { &*(arg as *const SleepCycleCtx) };
            ctx.thread_ptr
                .store(thread::current_id(), Ordering::Release);
            ctx.sleeping.store(true, Ordering::Release);
            // SAFETY: `ctx.wake` is an initialized `KEVENT`.
            unsafe { wait::wait(Some((&raw const ctx.wake).cast_mut().cast()), None) };
        }
        let mut sctx = SleepCycleCtx {
            sleeping: AtomicBool::new(false),
            // SAFETY: initialized via `init_event_raw` below.
            wake: unsafe { core::mem::zeroed() },
            thread_ptr: AtomicUsize::new(0),
        };
        // SAFETY: initializing local `KEVENT`.
        unsafe {
            wait::init_event_raw(
                &raw mut sctx.wake,
                crate::kcore::EventKind::Notification,
                false,
            );
        }
        let before = thread::count();
        thread::create(
            sleep_cycle_worker,
            (&raw const sctx).addr(),
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        )
        .map_err(|_| "sched-audit: failed to spawn sleep_cycle_worker")?;
        while !sctx.sleeping.load(Ordering::Acquire) {
            thread::yield_now();
        }
        wait::delay(-100_000); // 10 ms to ensure worker is parked in wait
        let worker_ptr = core::ptr::with_exposed_provenance_mut::<thread::Thread>(
            sctx.thread_ptr.load(Ordering::Acquire),
        );
        let mut stamp1 = 0u64;
        let mut stamp2 = 0u64;
        // SAFETY: `worker_ptr` is kept live until `sctx.wake` is signaled below.
        let c1 = unsafe { KeQueryTotalCycleTimeThread(worker_ptr, &raw mut stamp1) };
        time::stall(2_000); // 2 ms busy stall on current CPU
        // SAFETY: `worker_ptr` is still blocked on `sctx.wake`.
        let c2 = unsafe { KeQueryTotalCycleTimeThread(worker_ptr, &raw mut stamp2) };
        // SAFETY: wake worker and join before checking errors.
        unsafe { wait::set_event_raw(&raw mut sctx.wake, 0) };
        while thread::count() != before {
            thread::yield_now();
        }
        if stamp2 <= stamp1 {
            return Err("sched-audit: KeQueryTotalCycleTimeThread timestamp did not advance");
        }
        if c1 != c2 {
            return Err("sched-audit: sleeping thread cycle time advanced while blocked");
        }

        // 11b. Current thread's `ThreadTimes` and process's `ProcessTimes` must
        // report non-zero `KernelTime` after doing work.
        let mut t_times = [0i64; 4];
        let mut p_times = [0i64; 4];
        let mut rlen = 0u32;
        // SAFETY: kernel-mode query into stack buffer for current thread (-2).
        let st_t = unsafe {
            NtQueryInformationThread(
                Handle::from_u64(u64::MAX - 1),
                1, // ThreadTimes
                (&raw mut t_times).cast(),
                32,
                &raw mut rlen,
            )
        };
        // SAFETY: kernel-mode query into stack buffer for current process (-1).
        let st_p = unsafe {
            NtQueryInformationProcess(
                Handle::from_u64(u64::MAX),
                4, // ProcessTimes
                (&raw mut p_times).cast(),
                32,
                &raw mut rlen,
            )
        };
        if st_t != STATUS_SUCCESS || st_p != STATUS_SUCCESS {
            return Err("sched-audit: ThreadTimes/ProcessTimes query failed");
        }
        if t_times[2] <= 0 || p_times[2] <= 0 {
            return Err("sched-audit: KernelTime is zero despite active execution");
        }

        // 11c. Wake burst of N threads on SMP must spread across >= 2 distinct CPUs.
        let n_cpus = smp::online_count();
        if n_cpus >= 2 {
            let n_workers = n_cpus.min(4);
            struct BurstCtx {
                // SAFETY: initialized via `init_event_raw`.
                go: KEVENT,
                // SAFETY: initialized via `init_event_raw`.
                all_done: KEVENT,
                n_workers: usize,
                ready: AtomicUsize,
                cpu_mask: AtomicU32,
                done: AtomicUsize,
            }
            fn burst_worker(arg: usize) {
                // SAFETY: `arg` points to stack-pinned `BurstCtx` live until join.
                let ctx = unsafe { &*(arg as *const BurstCtx) };
                ctx.ready.fetch_add(1, Ordering::Release);
                // SAFETY: `ctx.go` is an initialized `KEVENT`.
                unsafe { wait::wait(Some((&raw const ctx.go).cast_mut().cast()), None) };
                let cpu = pcr::current_processor();
                if cpu < 32 {
                    ctx.cpu_mask.fetch_or(1u32 << cpu, Ordering::AcqRel);
                }
                time::stall(2_000); // hold CPU 2 ms so siblings land on other CPUs
                if ctx.done.fetch_add(1, Ordering::AcqRel) + 1 == ctx.n_workers {
                    // SAFETY: `ctx.all_done` is an initialized `KEVENT`.
                    unsafe { wait::set_event_raw((&raw const ctx.all_done).cast_mut(), 0) };
                }
            }
            let mut bctx = BurstCtx {
                // SAFETY: initialized below.
                go: unsafe { core::mem::zeroed() },
                // SAFETY: initialized below.
                all_done: unsafe { core::mem::zeroed() },
                n_workers,
                ready: AtomicUsize::new(0),
                cpu_mask: AtomicU32::new(0),
                done: AtomicUsize::new(0),
            };
            // SAFETY: initializing local `KEVENT`s.
            unsafe {
                wait::init_event_raw(
                    &raw mut bctx.go,
                    crate::kcore::EventKind::Notification,
                    false,
                );
                wait::init_event_raw(
                    &raw mut bctx.all_done,
                    crate::kcore::EventKind::Notification,
                    false,
                );
            }
            let before_b = thread::count();
            for _ in 0..n_workers {
                thread::create(
                    burst_worker,
                    (&raw const bctx).addr(),
                    thread::NORMAL_PRIORITY,
                    thread::ANYWHERE,
                )
                .map_err(|_| "sched-audit: failed to spawn burst_worker")?;
            }
            while bctx.ready.load(Ordering::Acquire) < n_workers {
                thread::yield_now();
            }
            wait::delay(-100_000); // 10 ms so all workers block and peer CPUs idle
            // SAFETY: wake all N workers in a single burst, then block so this
            // CPU is immediately free to run a burst worker on 2-CPU systems.
            unsafe { wait::set_event_raw(&raw mut bctx.go, 0) };
            // SAFETY: `bctx.all_done` is an initialized `KEVENT`.
            unsafe { wait::wait(Some((&raw mut bctx.all_done).cast()), None) };
            while thread::count() != before_b {
                thread::yield_now();
            }
            if bctx.cpu_mask.load(Ordering::Acquire).count_ones() < 2 {
                return Err("sched-audit: wake burst stacked onto a single CPU");
            }
        }
    }

    // 12. Audit Finding 10: transitive priority inheritance across `PushLock`
    //     and `ERESOURCE` chains (`T_high(13) -> LockA -> T_mid(8) -> LockB -> T_low(4)`),
    //     boosting `T_low` to 13 well below the 300 ms starvation window and
    //     restoring `T_low` to 4 immediately upon releasing `LockB`.
    {
        use crate::executive::pushlock::{PassiveRank, PushLock};
        use core::sync::atomic::{AtomicU8, Ordering};
        use nk_ntabi::ke::KEVENT;

        struct PiChainCtx {
            lock_a: PushLock<u32>,
            lock_b: PushLock<u32>,
            low_locked_b: KEVENT,
            mid_locked_a: KEVENT,
            low_boosted: KEVENT,
            release_low: KEVENT,
            low_done: KEVENT,
            low_peak_prio: AtomicU8,
            low_after_prio: AtomicU8,
            mid_after_prio: AtomicU8,
            high_done: KEVENT,
        }

        fn pi_low(arg: usize) {
            // SAFETY: `arg` points to stack-pinned `PiChainCtx` live until join.
            let ctx = unsafe { &*(arg as *const PiChainCtx) };
            {
                let mut g = ctx.lock_b.lock();
                *g += 1;
                // SAFETY: `low_locked_b` is initialized.
                unsafe { wait::set_event_raw((&raw const ctx.low_locked_b).cast_mut(), 0) };
                // Wait for transitive PI boost to reach 13, signal `low_boosted`,
                // then block on `release_low` so UP (`smp=1`) yields cleanly to
                // the lower-priority test runner without waiting for starvation.
                for _ in 0..40 {
                    let p = thread::current_priority();
                    ctx.low_peak_prio.fetch_max(p, Ordering::AcqRel);
                    if p >= 13 {
                        break;
                    }
                    wait::delay(-20_000); // 2 ms
                }
                // SAFETY: `low_boosted` is initialized.
                unsafe { wait::set_event_raw((&raw const ctx.low_boosted).cast_mut(), 0) };
                // SAFETY: `release_low` is initialized.
                unsafe { wait::wait(Some((&raw const ctx.release_low).cast_mut().cast()), None) };
            }
            ctx.low_after_prio
                .store(thread::current_priority(), Ordering::Release);
            // SAFETY: `low_done` is initialized.
            unsafe { wait::set_event_raw((&raw const ctx.low_done).cast_mut(), 0) };
        }

        fn pi_mid(arg: usize) {
            // SAFETY: `arg` points to stack-pinned `PiChainCtx` live until join.
            let ctx = unsafe { &*(arg as *const PiChainCtx) };
            {
                let mut ga = ctx.lock_a.lock();
                *ga += 1;
                // SAFETY: `mid_locked_a` is initialized.
                unsafe { wait::set_event_raw((&raw const ctx.mid_locked_a).cast_mut(), 0) };
                let mut gb = ctx.lock_b.lock();
                *gb += 1;
                drop(gb);
            }
            ctx.mid_after_prio
                .store(thread::current_priority(), Ordering::Release);
        }

        fn pi_high(arg: usize) {
            // SAFETY: `arg` points to stack-pinned `PiChainCtx` live until join.
            let ctx = unsafe { &*(arg as *const PiChainCtx) };
            let mut ga = ctx.lock_a.lock();
            *ga += 1;
            drop(ga);
            // SAFETY: `high_done` is initialized.
            unsafe { wait::set_event_raw((&raw const ctx.high_done).cast_mut(), 0) };
        }

        let mut pctx = PiChainCtx {
            lock_a: PushLock::ranked(PassiveRank::AtomTable, 0),
            lock_b: PushLock::ranked(PassiveRank::DevApiNotify, 0),
            // SAFETY: initialized below.
            low_locked_b: unsafe { core::mem::zeroed() },
            // SAFETY: initialized below.
            mid_locked_a: unsafe { core::mem::zeroed() },
            // SAFETY: initialized below.
            low_boosted: unsafe { core::mem::zeroed() },
            // SAFETY: initialized below.
            release_low: unsafe { core::mem::zeroed() },
            // SAFETY: initialized below.
            low_done: unsafe { core::mem::zeroed() },
            low_peak_prio: AtomicU8::new(0),
            low_after_prio: AtomicU8::new(0),
            mid_after_prio: AtomicU8::new(0),
            // SAFETY: initialized below.
            high_done: unsafe { core::mem::zeroed() },
        };
        // SAFETY: initializing local `KEVENT`s.
        unsafe {
            wait::init_event_raw(
                &raw mut pctx.low_locked_b,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut pctx.mid_locked_a,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut pctx.low_boosted,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut pctx.release_low,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut pctx.low_done,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut pctx.high_done,
                crate::kcore::EventKind::Notification,
                false,
            );
        }
        let before_pi = thread::count();
        thread::create(pi_low, (&raw const pctx).addr(), 4, thread::ANYWHERE)
            .map_err(|_| "pi-audit: failed to spawn pi_low")?;
        // SAFETY: wait for `pi_low` to acquire `lock_b`.
        unsafe { wait::wait(Some((&raw mut pctx.low_locked_b).cast()), None) };

        thread::create(pi_mid, (&raw const pctx).addr(), 8, thread::ANYWHERE)
            .map_err(|_| "pi-audit: failed to spawn pi_mid")?;
        // SAFETY: wait for `pi_mid` to acquire `lock_a` and block on `lock_b`.
        unsafe { wait::wait(Some((&raw mut pctx.mid_locked_a).cast()), None) };
        wait::delay(-100_000); // 10 ms so `pi_mid` blocks on `lock_b`

        thread::create(pi_high, (&raw const pctx).addr(), 13, thread::ANYWHERE)
            .map_err(|_| "pi-audit: failed to spawn pi_high")?;
        // Wait for `pi_low` to observe transitive PI boost to 13 (strictly < 300 ms
        // starvation window) and park on `release_low`.
        // SAFETY: `low_boosted` is initialized.
        unsafe { wait::wait(Some((&raw mut pctx.low_boosted).cast()), None) };
        let observed_peak = pctx.low_peak_prio.load(Ordering::Acquire);
        // Release `pi_low` with increment 0 (no dynamic wake boost) and block on
        // `high_done` + `low_done` so UP (`smp=1`) lets prio-4 `pi_low` record
        // its restored priority immediately without starving behind prio-8 runner.
        // SAFETY: `release_low` is initialized.
        unsafe { wait::set_event_raw(&raw mut pctx.release_low, 0) };
        // SAFETY: `high_done` is initialized.
        unsafe { wait::wait(Some((&raw mut pctx.high_done).cast()), None) };
        // SAFETY: `low_done` is initialized.
        unsafe { wait::wait(Some((&raw mut pctx.low_done).cast()), None) };
        while thread::count() != before_pi {
            wait::delay(-10_000); // 1 ms sleep so prio-4 teardown never starves on UP
        }
        if observed_peak < 13 {
            return Err(
                "pi-audit: T_low did not inherit transitive priority 13 across PushLock chain",
            );
        }
        if pctx.low_after_prio.load(Ordering::Acquire) != 4 {
            return Err("pi-audit: T_low did not restore priority to 4 after releasing LockB");
        }
        if pctx.mid_after_prio.load(Ordering::Acquire) != 8 {
            return Err("pi-audit: T_mid did not restore priority to 8 after releasing LockA");
        }
    }
    Ok(())
}

/// Regression tests for Commit 2:
/// - `NtCreateLowBoxToken` rejects non-AppContainer SIDs (`S-1-5-18`,
///   `S-1-5-32-544`) and stores valid `S-1-15-2-*` outside `groups`;
/// - `with_kernel_previous_mode` restores `PreviousMode` across SEH unwind;
/// - `NtSetInformationToken` enforces `TOKEN_ADJUST_DEFAULT` and persists
///   `TokenIntegrityLevel` / `TokenOwner` / `TokenDefaultDacl`;
/// - `NtAccessCheck` returns `STATUS_NO_IMPERSONATION_TOKEN` (`0xC000005C`)
///   for a Primary token.
fn se_hardening_audit() -> Result<(), &'static str> {
    use crate::kcore::thread::{previous_mode, with_kernel_previous_mode};
    use crate::lib::security::information::{TOKEN_INTEGRITY_LEVEL, TOKEN_IS_APP_CONTAINER};
    use crate::lib::security::token::{ADMINISTRATORS, LOCAL_SYSTEM};
    use crate::syscall::nt::{
        NtAccessCheck, NtCreateLowBoxToken, NtOpenProcessTokenEx, NtQueryInformationToken,
        NtSetInformationToken,
    };
    use crate::testhooks::with_user_previous_mode;
    use nk_ntabi::ob::GENERIC_MAPPING;
    use nk_ntabi::se::PRIVILEGE_SET;
    use nk_ntabi::status::{
        STATUS_ACCESS_DENIED, STATUS_INVALID_PARAMETER, STATUS_NO_IMPERSONATION_TOKEN,
        STATUS_SUCCESS,
    };

    // Open current process's primary token (for KernelMode tests).
    let mut h_tok = nk_ntabi::ob::Handle::NULL;
    // SAFETY: kernel-mode handle output.
    let st = unsafe {
        NtOpenProcessTokenEx(
            nk_ntabi::ob::Handle::CURRENT_PROCESS,
            0x000F_01FF,
            0x0200, // OBJ_KERNEL_HANDLE
            &raw mut h_tok,
        )
    };
    if st != STATUS_SUCCESS {
        return Err("NtOpenProcessTokenEx failed");
    }

    // 1. NtAccessCheck on Primary token must return STATUS_NO_IMPERSONATION_TOKEN (0xC000005C).
    let gm = GENERIC_MAPPING {
        GenericRead: 1,
        GenericWrite: 2,
        GenericExecute: 4,
        GenericAll: 7,
    };
    let mut ps = PRIVILEGE_SET {
        PrivilegeCount: 0,
        Control: 0,
        Privilege: [nk_ntabi::se::LUID_AND_ATTRIBUTES {
            Luid: nk_ntabi::se::LUID {
                LowPart: 0,
                HighPart: 0,
            },
            Attributes: 0,
        }],
    };
    let mut ps_len = size_of::<PRIVILEGE_SET>() as u32;
    let mut granted = 0u32;
    let mut acc_st = 0i32;
    let sd =
        crate::lib::security::assign::assign_security(&crate::lib::security::assign::Creation {
            parent: None,
            explicit: None,
            token: &crate::lib::security::token::Token::system(),
            is_directory: false,
            mapping: crate::lib::security::access::GenericMapping {
                read: 1,
                write: 2,
                execute: 4,
                all: 7,
            },
            kernel_mode: true,
        })
        .map_err(|_| "assign_security failed")?;
    // SAFETY: valid kernel pointers.
    let st_ac = unsafe {
        NtAccessCheck(
            sd.as_ptr().cast(),
            h_tok,
            1,
            &raw const gm,
            (&raw mut ps).cast(),
            &raw mut ps_len,
            &raw mut granted,
            &raw mut acc_st,
        )
    };
    if st_ac != STATUS_NO_IMPERSONATION_TOKEN {
        let _ = handle::close(h_tok.as_u64());
        return Err("NtAccessCheck did not return STATUS_NO_IMPERSONATION_TOKEN (0xC000005C)");
    }

    // 2. NtCreateLowBoxToken must reject S-1-5-18 and S-1-5-32-544, and
    // accept a valid S-1-15-2-* package SID without adding it to enabled groups.
    let mut h_bad = nk_ntabi::ob::Handle::NULL;
    for bad_sid in [&LOCAL_SYSTEM[..], &ADMINISTRATORS[..]] {
        // SAFETY: valid kernel SID bytes.
        let st_bad = unsafe {
            NtCreateLowBoxToken(
                &raw mut h_bad,
                h_tok,
                0x000F_01FF,
                core::ptr::null(),
                bad_sid.as_ptr().cast(),
                0,
                core::ptr::null_mut(),
                0,
                core::ptr::null(),
            )
        };
        if st_bad != STATUS_INVALID_PARAMETER {
            let _ = handle::close(h_tok.as_u64());
            return Err("NtCreateLowBoxToken accepted non-AppContainer SID");
        }
    }
    let (pkg_bytes, pkg_len) = crate::lib::security::sid(15, &[2, 1, 2, 3, 4, 5, 6, 7]);
    let mut h_low = nk_ntabi::ob::Handle::NULL;
    // SAFETY: valid AppContainer package SID.
    let st_low = unsafe {
        NtCreateLowBoxToken(
            &raw mut h_low,
            h_tok,
            0x000F_01FF,
            core::ptr::null(),
            pkg_bytes[..pkg_len].as_ptr().cast(),
            0,
            core::ptr::null_mut(),
            0,
            core::ptr::null(),
        )
    };
    if st_low != STATUS_SUCCESS {
        let _ = handle::close(h_tok.as_u64());
        return Err("NtCreateLowBoxToken failed for valid S-1-15-2-* package SID");
    }
    let mut is_ac = 0u32;
    let mut ret_len = 0u32;
    // SAFETY: valid token handle and local output buffer.
    let st_qac = unsafe {
        NtQueryInformationToken(
            h_low,
            TOKEN_IS_APP_CONTAINER,
            (&raw mut is_ac).cast(),
            4,
            &raw mut ret_len,
        )
    };
    if st_qac != STATUS_SUCCESS || is_ac != 1 {
        let _ = handle::close(h_low.as_u64());
        let _ = handle::close(h_tok.as_u64());
        return Err("LowBox token did not report TokenIsAppContainer == 1");
    }

    // 3. NtSetInformationToken(TokenIntegrityLevel) updates live integrity RID
    // and enforces TOKEN_ADJUST_DEFAULT for user-mode callers.
    let (low_label, low_label_len) = crate::lib::security::sid(16, &[0x1000]);
    #[repr(C)]
    struct MandatoryLabel {
        sid: *const u8,
        attrs: u32,
        _pad: u32,
    }
    let lbl = MandatoryLabel {
        sid: low_label[..low_label_len].as_ptr(),
        attrs: crate::lib::security::token::SE_GROUP_INTEGRITY
            | crate::lib::security::token::SE_GROUP_INTEGRITY_ENABLED,
        _pad: 0,
    };
    // SAFETY: valid kernel handle and label buffer.
    let st_set_il = unsafe {
        NtSetInformationToken(
            h_low,
            TOKEN_INTEGRITY_LEVEL,
            (&raw const lbl).cast(),
            size_of::<MandatoryLabel>() as u32,
        )
    };
    if st_set_il != STATUS_SUCCESS {
        let _ = handle::close(h_low.as_u64());
        let _ = handle::close(h_tok.as_u64());
        return Err("NtSetInformationToken(TokenIntegrityLevel) failed");
    }
    let mut il_buf = [0u8; 64];
    // SAFETY: valid token handle and buffer.
    let st_qil = unsafe {
        NtQueryInformationToken(
            h_low,
            TOKEN_INTEGRITY_LEVEL,
            il_buf.as_mut_ptr().cast(),
            il_buf.len() as u32,
            &raw mut ret_len,
        )
    };
    if st_qil != STATUS_SUCCESS {
        let _ = handle::close(h_low.as_u64());
        let _ = handle::close(h_tok.as_u64());
        return Err("NtQueryInformationToken(TokenIntegrityLevel) failed");
    }
    let sid_out_ptr = usize::from_le_bytes(il_buf[0..8].try_into().unwrap());
    let sid_off = sid_out_ptr.wrapping_sub(il_buf.as_ptr().addr());
    if sid_off + 12 > il_buf.len()
        || u32::from_le_bytes(il_buf[sid_off + 8..sid_off + 12].try_into().unwrap()) != 0x1000
    {
        let _ = handle::close(h_low.as_u64());
        let _ = handle::close(h_tok.as_u64());
        return Err("NtSetInformationToken(TokenIntegrityLevel) did not persist lowered RID");
    }

    // Read-only non-kernel handle must fail TOKEN_INTEGRITY_LEVEL under UserMode.
    let low_ref = handle::reference(h_low.as_u64(), Some(&crate::object::object::TOKEN_TYPE))
        .map_err(|_| "failed to reference LowBox token")?;
    if let Ok(h_ro) = low_ref.open_handle_with_reason(
        0x0008,
        crate::lib::object::handles::Attributes::default(),
        false,
        1,
    ) {
        let st_denied = with_user_previous_mode(|| {
            // SAFETY: access check runs before probing pointer.
            unsafe {
                NtSetInformationToken(
                    nk_ntabi::ob::Handle::from_u64(h_ro),
                    TOKEN_INTEGRITY_LEVEL,
                    core::ptr::null(),
                    size_of::<MandatoryLabel>() as u32,
                )
            }
        });
        let _ = handle::close_for(h_ro, &crate::syscall::capture::Requestor::user());
        if st_denied != STATUS_ACCESS_DENIED {
            let _ = handle::close(h_low.as_u64());
            let _ = handle::close(h_tok.as_u64());
            return Err(
                "NtSetInformationToken(TokenIntegrityLevel) lacked TOKEN_ADJUST_DEFAULT check",
            );
        }
    }

    // 4. verify `with_kernel_previous_mode` switches to KernelMode and restores UserMode.
    let (seen_inside, restored) = with_user_previous_mode(|| {
        // SAFETY: selftest verifying `with_kernel_previous_mode` switches and restores mode.
        let inside = unsafe { with_kernel_previous_mode(previous_mode) };
        let after = previous_mode();
        (inside, after)
    });
    let _ = handle::close(h_low.as_u64());
    let _ = handle::close(h_tok.as_u64());
    if seen_inside != crate::syscall::capture::PreviousMode::Kernel
        || restored != crate::syscall::capture::PreviousMode::User
    {
        return Err("with_kernel_previous_mode failed to switch/restore PreviousMode");
    }
    Ok(())
}

/// Regression tests for Commit 3 (`ARCH-C2` part A):
/// - Lock-free `verified_block_of_type` accepts live OB objects and rejects
///   stack-allocated fake objects and wrong types;
/// - `UserMode` `OBJ_PERMANENT` without `SeCreatePermanentPrivilege` fails
///   `STATUS_PRIVILEGE_NOT_HELD`;
/// - `UserMode` creation under `\` fails `STATUS_ACCESS_DENIED` while
///   `\BaseNamedObjects` succeeds;
/// - `ObInsertObject` with `OBJ_OPENIF` enforces target SD access checks;
/// - `ObSetSecurityObjectByPointer` + `ObGetObjectSecurity` dispatch via
///   `SecurityProcedure` on `KEY_TYPE` and `DEVICE_TYPE`;
/// - `NtDuplicateObject` denies `UserMode` access expansion on null-SD objects.
fn ob_audit() -> Result<(), &'static str> {
    use crate::object::object;
    use crate::security::exports::{PsImpersonateClient, PsRevertToSelf};
    use crate::testhooks::with_user_previous_mode;
    use nk_ntabi::io::{FILE_OBJECT, USER_MODE};
    use nk_ntabi::status::{STATUS_ACCESS_DENIED, STATUS_PRIVILEGE_NOT_HELD, STATUS_SUCCESS};

    struct RevertGuard;
    impl Drop for RevertGuard {
        fn drop(&mut self) {
            PsRevertToSelf();
        }
    }

    // 1. ARCH-C2: lock-free verified_block_of_type rejects stack fake & wrong type, accepts live OB.
    let stack_fo = core::mem::MaybeUninit::<FILE_OBJECT>::zeroed();
    // SAFETY: pointer to stack memory, verified_block_of_type validates range & header cookie.
    if unsafe {
        object::verified_block_of_type(stack_fo.as_ptr().cast_mut().cast(), &object::FILE_TYPE)
    }
    .is_some()
    {
        return Err("verified_block_of_type accepted stack-allocated FILE_OBJECT");
    }
    let live_fo = object::create(&object::FILE_TYPE, size_of::<FILE_OBJECT>())
        .ok_or("failed to allocate FILE_OBJECT")?;
    // SAFETY: `live_fo` is a live OB-allocated FILE_OBJECT.
    let ok_same = unsafe { object::verified_block_of_type(live_fo, &object::FILE_TYPE).is_some() };
    // SAFETY: `live_fo` is a live OB object; checking wrong type must return None.
    let ok_wrong =
        unsafe { object::verified_block_of_type(live_fo, &object::EVENT_TYPE).is_none() };
    // SAFETY: releasing our reference to `live_fo`.
    unsafe { object::dereference(live_fo) };
    if !ok_same || !ok_wrong {
        return Err("verified_block_of_type failed type check on live FILE_OBJECT");
    }

    // 2. under an unprivileged standard-user impersonation token
    // (member of Everyone/WD, NOT SYSTEM/Administrators, no SeCreatePermanentPrivilege),
    // UserMode OBJ_PERMANENT must fail STATUS_PRIVILEGE_NOT_HELD and creation under `\`
    // must fail STATUS_ACCESS_DENIED, while `\BaseNamedObjects` succeeds.
    let mut unpriv_tok = crate::lib::security::token::Token::anonymous();
    unpriv_tok.set_integrity_level(crate::lib::security::token::SECURITY_MANDATORY_MEDIUM_RID);
    unpriv_tok
        .groups
        .push(crate::lib::security::token::SidAndAttributes {
            sid: crate::lib::security::Sid::from_slice(&crate::lib::security::token::WORLD)
                .expect("valid well-known SID"),
            attributes: crate::lib::security::token::SE_GROUP_ENABLED
                | crate::lib::security::token::SE_GROUP_MANDATORY,
        });
    let low_ref = crate::security::token::create(unpriv_tok)
        .ok_or("failed to create unprivileged test token")?;

    // Prepare a SYSTEM-only event in `\BaseNamedObjects` for the OBJ_OPENIF check.
    let openif_path: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\nk_ob_audit_openif"
        .encode_utf16()
        .collect();
    let sys_only_sd = crate::lib::security::sddl::parse("O:SYG:SYD:P(A;;0x001F0003;;;SY)")
        .map_err(|_| "parse sys_only_sd failed")?;
    let (sys_evt, _) = super::with_kernel_rq(|kern_rq| {
        crate::object::create_event_with_sd_ref(
            None,
            &openif_path,
            nk_ntabi::ob::OBJ_CASE_INSENSITIVE,
            0,
            0,
            Some(&sys_only_sd),
            kern_rq,
        )
    })
    .map_err(|_| "create_event_with_sd_ref failed")?;

    // Impersonate the LowBox token (lacks SeCreatePermanentPrivilege and Administrators).
    let res_impersonated: Result<(), &'static str> = (|| {
        // SAFETY: current thread and live `low_ref` token.
        let st_imp = unsafe {
            PsImpersonateClient(
                thread::CurrentThread::current().ptr().cast(),
                low_ref.as_ptr(),
                0,
                0,
                2, // SecurityImpersonation
            )
        };
        if st_imp != STATUS_SUCCESS {
            return Err("PsImpersonateClient failed");
        }
        let _revert = RevertGuard;

        // 2a. UserMode OBJ_PERMANENT must fail STATUS_PRIVILEGE_NOT_HELD.
        let perm_path: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\nk_ob_audit_perm"
            .encode_utf16()
            .collect();
        let user_rq = crate::syscall::capture::Requestor::user();
        match crate::object::create_event_with_sd_ref(
            None,
            &perm_path,
            nk_ntabi::ob::OBJ_PERMANENT | nk_ntabi::ob::OBJ_CASE_INSENSITIVE,
            0,
            0,
            None,
            &user_rq,
        ) {
            Err(st) if st.as_raw() == STATUS_PRIVILEGE_NOT_HELD => {}
            Ok((b, _)) => {
                // SAFETY: `b` is a live referenced event created above.
                unsafe { crate::object::remove(b.as_ptr().cast()) };
                return Err("UserMode OBJ_PERMANENT succeeded without privilege");
            }
            Err(_) => return Err("UserMode OBJ_PERMANENT returned unexpected status"),
        }

        // 2b. UserMode creation directly under `\` must fail STATUS_ACCESS_DENIED.
        let root_path: alloc::vec::Vec<u16> = "\\nk_ob_audit_root_denied".encode_utf16().collect();
        match crate::object::create_event_with_sd_ref(
            None,
            &root_path,
            nk_ntabi::ob::OBJ_CASE_INSENSITIVE,
            0,
            0,
            None,
            &user_rq,
        ) {
            Err(st) if st.as_raw() == STATUS_ACCESS_DENIED => {}
            Ok((b, _)) => {
                // SAFETY: `b` is a live referenced event created above.
                unsafe { crate::object::remove(b.as_ptr().cast()) };
                return Err("UserMode object creation under \\ succeeded");
            }
            Err(_) => return Err("UserMode creation under \\ returned unexpected status"),
        }

        // 2c. UserMode creation under `\BaseNamedObjects` must succeed.
        let bno_path: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\nk_ob_audit_ok"
            .encode_utf16()
            .collect();
        match crate::object::create_event_with_sd_ref(
            None,
            &bno_path,
            nk_ntabi::ob::OBJ_CASE_INSENSITIVE,
            0,
            0,
            None,
            &user_rq,
        ) {
            Ok((b, false)) => {
                // SAFETY: `b` is a live referenced event created above.
                unsafe { crate::object::remove(b.as_ptr().cast()) };
            }
            _ => return Err("UserMode creation under \\BaseNamedObjects failed"),
        }

        // 3. ObInsertObject with OBJ_OPENIF must enforce target SD under UserMode.
        let mut oa_name = nk_ntabi::io::UNICODE_STRING {
            Length: (openif_path.len() * 2) as u16,
            MaximumLength: (openif_path.len() * 2) as u16,
            Buffer: openif_path.as_ptr().cast_mut(),
        };
        let oa = nk_ntabi::ob::OBJECT_ATTRIBUTES {
            Length: size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw mut oa_name,
            Attributes: 0x0000_0080 | 0x0000_0400, // OBJ_OPENIF | OBJ_FORCE_ACCESS_CHECK
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut obj: *mut c_void = core::ptr::null_mut();
        // SAFETY: creating a new event via ObCreateObject with kernel-stack `oa`.
        let st_cr = unsafe {
            crate::object::exports::ObCreateObject(
                KERNEL_MODE,
                object::ExEventObjectType.value(),
                &raw const oa,
                USER_MODE,
                core::ptr::null_mut(),
                size_of::<KEVENT>() as u32,
                0,
                0,
                &raw mut obj,
            )
        };
        if st_cr != STATUS_SUCCESS {
            return Err("ObCreateObject failed for OBJ_OPENIF check");
        }
        let mut h_out = nk_ntabi::ob::Handle::NULL;
        let st_ins = with_user_previous_mode(|| {
            // SAFETY: `obj` is a freshly created event from `ObCreateObject`; `ObInsertObject` consumes its reference.
            unsafe {
                crate::object::exports::ObInsertObject(
                    obj,
                    core::ptr::null_mut(),
                    0x001F_0003,
                    0,
                    core::ptr::null_mut(),
                    &raw mut h_out,
                )
            }
        });
        if st_ins != STATUS_ACCESS_DENIED {
            if !h_out.is_null() {
                let _ =
                    handle::close_for(h_out.as_u64(), &crate::syscall::capture::Requestor::user());
            }
            return Err("ObInsertObject(OBJ_OPENIF) bypassed target SD access check");
        }
        Ok(())
    })();

    // SAFETY: `sys_evt` is a live named event created above.
    unsafe { crate::object::remove(sys_evt.as_ptr().cast()) };
    drop(sys_evt);
    drop(low_ref);
    res_impersonated?;

    // 4. ARCH-C2: SecurityProcedure dispatch on DEVICE_TYPE (no recursion) and KEY_TYPE.
    let mut drv = core::mem::MaybeUninit::<DRIVER_OBJECT>::zeroed();
    let mut dev: *mut DEVICE_OBJECT = core::ptr::null_mut();
    // SAFETY: temporary driver struct valid across IoCreateDevice..IoDeleteDevice.
    if unsafe {
        IoCreateDevice(
            drv.as_mut_ptr(),
            0,
            core::ptr::null(),
            0x22,
            0,
            0,
            &raw mut dev,
        )
    } != STATUS_SUCCESS
    {
        return Err("IoCreateDevice failed in ob.audit");
    }
    let st_dev_sd =
        // SAFETY: `dev` is a live DEVICE_OBJECT; `sys_only_sd` is a valid self-relative SD.
        unsafe { crate::security::exports::ObSetSecurityObjectByPointer(dev.cast(), 0x0000_0004, sys_only_sd.as_ptr().cast()) };
    let mut got_sd: *mut c_void = core::ptr::null_mut();
    let mut got_alloc = 0u8;
    // SAFETY: `dev` is a live DEVICE_OBJECT.
    let st_dev_get = unsafe {
        crate::object::exports::ObGetObjectSecurity(dev.cast(), &raw mut got_sd, &raw mut got_alloc)
    };
    if st_dev_get == STATUS_SUCCESS && !got_sd.is_null() {
        // SAFETY: matches `ObGetObjectSecurity`.
        unsafe { crate::object::exports::ObReleaseObjectSecurity(got_sd, got_alloc) };
    }
    // SAFETY: deleting temporary device created above.
    unsafe { IoDeleteDevice(dev) };
    if st_dev_sd != STATUS_SUCCESS || st_dev_get != STATUS_SUCCESS {
        return Err("SecurityProcedure set/get on DEVICE_TYPE failed");
    }

    // 5. Windows 10 NtDuplicateObject parity: null-SD objects allow UserMode
    //    access expansion (matching Windows 10), while KEY_TYPE handles refuse
    //    expansion regardless of their security descriptor.
    let null_sd_evt = object::create(&object::EVENT_TYPE, size_of::<KEVENT>())
        .ok_or("failed to create null-SD event")?;
    // SAFETY: fresh event body.
    unsafe {
        crate::kcore::wait::init_event_raw(
            null_sd_evt.cast(),
            crate::kcore::EventKind::Notification,
            false,
        )
    };
    // SAFETY: `null_sd_evt` is a live event object.
    let h_ro = unsafe {
        handle::open_with(
            null_sd_evt,
            0x0002_0000, // READ_CONTROL only
            crate::lib::object::handles::Attributes::default(),
            false,
        )
    }
    .map_err(|_| "open_with failed for null-SD event")?;
    // SAFETY: handle now owns a reference; drop creation reference.
    unsafe { object::dereference(null_sd_evt) };
    let mut h_dup = nk_ntabi::ob::Handle::NULL;
    let cur_proc = crate::process::process::system();
    // SAFETY: `cur_proc` is a live `EPROCESS`; `ObDuplicateObject` accepts a
    // kernel-mode `TargetHandle` out pointer even when `access_mode == USER_MODE`.
    let st_dup = unsafe {
        crate::object::exports::ObDuplicateObject(
            cur_proc,
            nk_ntabi::ob::Handle::from_u64(h_ro),
            cur_proc,
            &raw mut h_dup,
            0x001F_0003, // EVENT_ALL_ACCESS (expansion from READ_CONTROL)
            0,
            0,
            USER_MODE,
        )
    };
    let _ = handle::close_for(h_ro, &crate::syscall::capture::Requestor::user());
    if !h_dup.is_null() {
        let _ = handle::close_for(h_dup.as_u64(), &crate::syscall::capture::Requestor::user());
    }
    if st_dup != STATUS_SUCCESS {
        return Err("NtDuplicateObject refused UserMode access expansion on null-SD object");
    }

    // KEY_TYPE must refuse UserMode access expansion even under SYSTEM token.
    let reg_root: alloc::vec::Vec<u16> = "\\Registry\\Machine".encode_utf16().collect();
    let mut reg_us = nk_ntabi::io::UNICODE_STRING {
        Length: (reg_root.len() * 2) as u16,
        MaximumLength: (reg_root.len() * 2) as u16,
        Buffer: reg_root.as_ptr().cast_mut(),
    };
    let reg_oa = nk_ntabi::ob::OBJECT_ATTRIBUTES {
        Length: size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &raw mut reg_us,
        Attributes: 0x40, // OBJ_CASE_INSENSITIVE
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut key_ro = nk_ntabi::ob::Handle::NULL;
    // SAFETY: stack handle and OA in kernel mode.
    let st_key_open = unsafe {
        crate::syscall::zw::ZwOpenKey(
            &raw mut key_ro,
            0x0001, /* KEY_QUERY_VALUE */
            &raw const reg_oa,
        )
    };
    if st_key_open == STATUS_SUCCESS {
        // Re-open without the kernel-handle bit so `USER_MODE` lookup reaches
        // the `KEY_TYPE` expansion check instead of rejecting a kernel handle.
        // SAFETY: kernel-mode selftest referencing `key_ro`.
        let k_rq = unsafe { crate::syscall::capture::Requestor::kernel() };
        let (key_obj, _) = handle::reference_for(key_ro.as_u64(), None, 0, &k_rq)
            .map_err(|_| "reference_for on KEY_TYPE failed")?;
        let _ = crate::syscall::zw::ZwClose(key_ro);
        // SAFETY: `key_obj` keeps the `KEY_TYPE` body live.
        let h_key_ro = unsafe {
            handle::open_with(
                core::ptr::without_provenance_mut(key_obj.addr()),
                0x0001, // KEY_QUERY_VALUE only
                crate::lib::object::handles::Attributes::default(),
                false,
            )
        }
        .map_err(|_| "open_with failed for KEY_TYPE")?;
        drop(key_obj);
        let mut key_dup = nk_ntabi::ob::Handle::NULL;
        // SAFETY: `cur_proc` is live; kernel-mode out pointer with `USER_MODE`.
        let st_key_exp = unsafe {
            crate::object::exports::ObDuplicateObject(
                cur_proc,
                nk_ntabi::ob::Handle::from_u64(h_key_ro),
                cur_proc,
                &raw mut key_dup,
                0x000F_003F, // KEY_ALL_ACCESS
                0,
                0,
                USER_MODE,
            )
        };
        let _ = handle::close_for(h_key_ro, &crate::syscall::capture::Requestor::user());
        if !key_dup.is_null() {
            let _ = handle::close_for(
                key_dup.as_u64(),
                &crate::syscall::capture::Requestor::user(),
            );
        }
        if st_key_exp != STATUS_ACCESS_DENIED {
            return Err("NtDuplicateObject allowed UserMode access expansion on KEY_TYPE");
        }
    }

    Ok(())
}

/// Regression tests for Commit 4 (`ARCH-C1`):
/// - `MmAdvanceMdl` with `new_count == 0` unmaps and clears `MDL_PAGES_LOCKED`
///   and `MDL_MAPPED_TO_SYSTEM_VA` even when `skip_pages < old_pages`;
/// - `MmMapMdl` maps via a private temporary VA without mutating `MDL_MAPPED_TO_SYSTEM_VA`;
/// - `IoAllocateIrp(127, 0)` rejects `stack_size >= i8::MAX`;
/// - access-mask enforcement on `set_volume_information_as`,
///   `query_ea_as`, `set_ea_captured`, `query_quota_as`, `set_quota_captured`,
///   `query_information_as(FileBasicInformation)`, and `lock_control_as`;
/// - `set_volume_information_as` probes/fault-protects user buffers.
fn io_audit() -> Result<(), &'static str> {
    use crate::io::{file, mdl};
    use crate::object::object;
    use nk_ntabi::io::{FILE_OBJECT, FILE_WRITE_DATA, MDL_MAPPED_TO_SYSTEM_VA};
    use nk_ntabi::status::{STATUS_ACCESS_DENIED, STATUS_SUCCESS};

    // 1. IoAllocateIrp(i8::MAX, 0) must return null rather than overflowing CurrentLocation.
    if !crate::io::exports::IoAllocateIrp(i8::MAX, 0).is_null() {
        return Err("IoAllocateIrp(127) did not return null");
    }
    // 1b. IoAllocateIrpEx accepts the Windows 10 `(PDEVICE_OBJECT)-1` extension sentinel.
    // SAFETY: `(PDEVICE_OBJECT)-1` is the documented sentinel requesting an IRP extension.
    let ext_irp =
        unsafe { crate::io::exports::IoAllocateIrpEx(usize::MAX as *mut DEVICE_OBJECT, 2, 0) };
    if ext_irp.is_null() {
        return Err("IoAllocateIrpEx(-1 sentinel) returned null");
    }
    // SAFETY: `ext_irp` was just allocated by `IoAllocateIrpEx`.
    unsafe { crate::io::exports::IoFreeIrp(ext_irp) };

    // 2. MmMapMdl private mapping + MmAdvanceMdl full-range tail unlock/unmap.
    let buf = pool::alloc_zeroed(6000, u32::from_le_bytes(*b"IoAu"));
    if buf.is_null() {
        return Err("pool alloc failed in io.audit");
    }
    // SAFETY: `buf` is a live 6000-byte nonpaged pool buffer.
    let m = unsafe { IoAllocateMdl(buf.cast(), 6000, 0, 0, core::ptr::null_mut()) };
    if m.is_null() {
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { pool::free(buf) }.ok();
        return Err("IoAllocateMdl failed in io.audit");
    }
    // SAFETY: `m` describes `buf`; lock & map via MmMapMdl then test MmAdvanceMdl(6000).
    let res_mdl: Result<(), &'static str> = unsafe {
        mdl::probe_and_lock(
            m,
            crate::syscall::capture::PreviousMode::Kernel,
            IO_MODIFY_ACCESS,
        )
        .map_err(|_| "probe_and_lock failed in io.audit")?;
        static SAW_MAGIC: AtomicU32 = AtomicU32::new(0);
        /// # Safety
        /// Called by `MmMapMdl` with a valid temporary mapping of `m`.
        unsafe extern "C" fn map_cb(_ctx: *mut c_void, va: *mut c_void) {
            if !va.is_null() {
                // SAFETY: `va` is a writable temporary mapping of 6000 bytes.
                unsafe {
                    va.cast::<u32>().write(0xA55A_1234);
                    SAW_MAGIC.store(va.cast::<u32>().read(), Ordering::Release);
                }
            }
        }
        let st_map = crate::io::exports::MmMapMdl(
            m,
            0x04, /* PAGE_READWRITE */
            Some(map_cb),
            core::ptr::null_mut(),
        );
        if st_map != STATUS_SUCCESS || SAW_MAGIC.load(Ordering::Acquire) != 0xA55A_1234 {
            MmUnlockPages(m);
            return Err("MmMapMdl failed to map or invoke callback");
        }
        if (*m).MdlFlags & MDL_MAPPED_TO_SYSTEM_VA != 0 {
            MmUnlockPages(m);
            return Err("MmMapMdl mutated shared MDL_MAPPED_TO_SYSTEM_VA flag");
        }
        // Map `m` dynamically, then advance the entire 6000 bytes (`old_pages == 2`, `skip_pages == 1`).
        let va = crate::io::exports::MmMapLockedPagesSpecifyCache(
            m,
            KERNEL_MODE,
            1,
            core::ptr::null_mut(),
            0,
            0,
        );
        if va.is_null() {
            MmUnlockPages(m);
            return Err("MmMapLockedPagesSpecifyCache failed in io.audit");
        }
        let st_adv = crate::io::exports::MmAdvanceMdl(m, 6000);
        if st_adv != STATUS_SUCCESS {
            return Err("MmAdvanceMdl(6000) failed");
        }
        if (*m).ByteCount != 0
            || (*m).MdlFlags & MDL_PAGES_LOCKED != 0
            || (*m).MdlFlags & MDL_MAPPED_TO_SYSTEM_VA != 0
            || !(*m).MappedSystemVa.is_null()
        {
            return Err("MmAdvanceMdl(full) left locked/mapped flags or MappedSystemVa stale");
        }
        Ok(())
    };
    // SAFETY: `m` is unlocked/unmapped above (or on error paths); free MDL and buffer.
    unsafe { IoFreeMdl(m) };
    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { pool::free(buf) }.ok();
    res_mdl?;

    // 3. verify handle access masks and user buffer fault protection.
    /// # Safety
    /// Dispatch routine for the temporary test device in `io.audit`.
    unsafe extern "C" fn audit_dispatch(
        _dev: *mut DEVICE_OBJECT,
        req: *mut nk_ntabi::io::IRP,
    ) -> nk_ntabi::status::NTSTATUS {
        // SAFETY: `req` is a live IRP owned by this dispatch routine.
        unsafe {
            (*req).IoStatus.Status = STATUS_SUCCESS;
            (*req).IoStatus.Information = 0;
            crate::io::exports::IofCompleteRequest(req, 0);
        }
        STATUS_SUCCESS
    }
    let mut drv = core::mem::MaybeUninit::<DRIVER_OBJECT>::zeroed();
    // SAFETY: local `DRIVER_OBJECT` initialized before `IoCreateDevice`.
    unsafe {
        (*drv.as_mut_ptr())
            .MajorFunction
            .fill(crate::kcore::seh::DriverFn::some(audit_dispatch));
    }
    let mut dev: *mut DEVICE_OBJECT = core::ptr::null_mut();
    // SAFETY: `drv` stays live until after `IoDeleteDevice(dev)` below.
    if unsafe {
        IoCreateDevice(
            drv.as_mut_ptr(),
            0,
            core::ptr::null(),
            0x22,
            0,
            0,
            &raw mut dev,
        )
    } != STATUS_SUCCESS
    {
        return Err("IoCreateDevice failed in io.audit");
    }
    let fo = object::create(&object::FILE_TYPE, size_of::<FILE_OBJECT>())
        .ok_or("failed to create test FILE_OBJECT")?;
    // SAFETY: `dev` and `fo` are live; `file::deleted` releases one reference on `DeviceObject`.
    unsafe {
        crate::io::device::reference(dev);
        (*fo.cast::<FILE_OBJECT>()).DeviceObject = dev;
        crate::kcore::wait::init_event_raw(
            &raw mut (*fo.cast::<FILE_OBJECT>()).Event,
            crate::kcore::EventKind::Notification,
            false,
        );
    }
    let h_sync_only =
        // SAFETY: `fo` is a live `FILE_OBJECT`.
        unsafe {
            handle::open_with(
                fo,
                0x0010_0000, // SYNCHRONIZE only
                crate::lib::object::handles::Attributes::default(),
                false,
            )
        }
        .map_err(|_| "open_with(SYNCHRONIZE) failed")?;
    let h_write =
        // SAFETY: `fo` is a live `FILE_OBJECT`.
        unsafe {
            handle::open_with(
                fo,
                FILE_WRITE_DATA,
                crate::lib::object::handles::Attributes::default(),
                false,
            )
        }
        .map_err(|_| "open_with(FILE_WRITE_DATA) failed")?;
    // SAFETY: handles own references; drop initial creation reference.
    unsafe { object::dereference(fo) };

    let dummy = [0u8; 16];
    // SAFETY: user-mode access-denied test; buffer is never touched.
    let dummy_buf =
        unsafe { file::Buffer::from_raw(core::ptr::with_exposed_provenance_mut(0x1000), 16) };
    let check_denied = |res: Result<file::IoResult, file::IoError>| -> bool {
        matches!(
            res,
            Ok(file::IoResult {
                status: STATUS_ACCESS_DENIED,
                ..
            })
        ) || matches!(res, Err(file::IoError::Handle(st)) if st.as_raw() == STATUS_ACCESS_DENIED)
    };
    let user_rq = crate::syscall::capture::Requestor::user();
    let uh = crate::syscall::capture::UserHalf::new();
    let in_1000 = uh
        .user_in_buf(0x1000, 16)
        .into_io_buffer()
        .map_err(|_| "user_in_buf into_io_buffer failed")?;
    let out_1000 = uh
        .user_out_buf(0x1000, 16)
        .into_io_buffer()
        .map_err(|_| "user_out_buf into_io_buffer failed")?;
    let ok_sec5 = check_denied(file::set_volume_information_as(
        &user_rq,
        h_sync_only,
        2, // FileFsLabelInformation
        in_1000,
    )) && check_denied(file::query_ea_as(
        &user_rq,
        h_sync_only,
        out_1000,
        false,
        None,
        None,
        false,
    )) && check_denied(file::set_ea_captured(h_sync_only, &dummy, &user_rq))
        && check_denied(file::query_quota_as(
            &user_rq,
            h_sync_only,
            out_1000,
            false,
            None,
            None,
            false,
        ))
        && check_denied(file::set_quota_captured(h_sync_only, &dummy, &user_rq))
        && check_denied(
            // SAFETY: user-mode access check runs before probing buffer.
            unsafe {
                file::query_information_as(
                    h_sync_only,
                    4, // FileBasicInformation (requires FILE_READ_ATTRIBUTES)
                    dummy_buf,
                    &user_rq,
                )
            },
        )
        && check_denied(file::lock_control_as(
            h_sync_only,
            0x01,
            0,
            0,
            16,
            0,
            &user_rq,
        ));

    // set_volume_information_as with FILE_WRITE_DATA + unmapped user address 0x1000
    // must fault-protect via `system_buffer_as` and return STATUS_ACCESS_VIOLATION (not crash!).
    let res_probe = file::set_volume_information_as(&user_rq, h_write, 2, in_1000);
    let ok_probe = matches!(
        res_probe,
        Ok(file::IoResult {
            status: nk_ntabi::status::STATUS_ACCESS_VIOLATION,
            ..
        })
    ) || matches!(
        res_probe,
        Err(file::IoError::Refused(st)) if st.as_raw() == nk_ntabi::status::STATUS_ACCESS_VIOLATION
    );

    let _ = handle::close_for(h_sync_only, &crate::syscall::capture::Requestor::user());
    let _ = handle::close_for(h_write, &crate::syscall::capture::Requestor::user());

    // 4. Synchronous kernel-mode IRP completed at `DISPATCH_LEVEL` inside a guarded
    //    region must complete inline (setting `UserEvent` and `UserIosb` before
    //    `IoCallDriver` returns), never deferring an APC past the caller's stack frame.
    /// # Safety
    /// Dispatch routine that completes `req` synchronously at `DISPATCH_LEVEL`.
    unsafe extern "C" fn dispatch_level_complete(
        _dev: *mut DEVICE_OBJECT,
        req: *mut nk_ntabi::io::IRP,
    ) -> nk_ntabi::status::NTSTATUS {
        let old_irql = crate::kcore::exports::KfRaiseIrql(crate::kcore::irql::DISPATCH_LEVEL);
        // SAFETY: `req` is live and owned by this dispatch routine.
        unsafe {
            (*req).IoStatus.Status = STATUS_SUCCESS;
            (*req).IoStatus.Information = 0x42;
            crate::io::exports::IofCompleteRequest(req, 0);
        }
        crate::kcore::exports::KeLowerIrql(old_irql);
        STATUS_SUCCESS
    }
    // SAFETY: `drv` and `dev` are still live here.
    unsafe {
        (*drv.as_mut_ptr()).MajorFunction[nk_ntabi::io::IRP_MJ_DEVICE_CONTROL as usize] =
            crate::kcore::seh::DriverFn::some(dispatch_level_complete);
    }
    let mut sync_ev = core::mem::MaybeUninit::<KEVENT>::zeroed();
    let mut sync_iosb = nk_ntabi::io::IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    // SAFETY: local stack event and IOSB remain live across synchronous `IoCallDriver`.
    let (sync_st, ev_state_in_guard) = unsafe {
        crate::kcore::wait::init_event_raw(
            sync_ev.as_mut_ptr(),
            crate::kcore::EventKind::Notification,
            false,
        );
        crate::kcore::apc::enter_guarded_region();
        let req = crate::io::exports::IoBuildDeviceIoControlRequest(
            0x0022_0000,
            dev,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
            0,
            sync_ev.as_mut_ptr(),
            &raw mut sync_iosb,
        );
        let res = if req.is_null() {
            (nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES, 0)
        } else {
            let st = crate::io::exports::IofCallDriver(dev, req);
            let ev_st = crate::kcore::wait::read_state_event_raw(sync_ev.as_mut_ptr());
            (st, ev_st)
        };
        crate::kcore::apc::leave_guarded_region();
        res
    };

    // SAFETY: both handles closed and `fo` deleted; delete temporary device.
    unsafe { IoDeleteDevice(dev) };
    if sync_st != STATUS_SUCCESS || ev_state_in_guard == 0 || sync_iosb.Information != 0x42 {
        return Err(
            "synchronous kernel IRP at DISPATCH_LEVEL inside guarded region did not complete inline",
        );
    }
    if !ok_sec5 {
        return Err("access mask check failed on SYNCHRONIZE-only handle");
    }
    if !ok_probe {
        return Err(
            "set_volume_information_as did not return STATUS_ACCESS_VIOLATION on bad user buffer",
        );
    }
    Ok(())
}

/// Regression tests for Commit 5:
/// - `NtCreateSection` rejects `PAGE_GUARD` with `STATUS_INVALID_PAGE_PROTECTION`;
/// - `PfnDb::check()` holds cleanly across section/cache state;
/// - Cancelling an async oplock waiter after `PostIrpRoutine` invokes
///   `OplockWaitCompleteRoutine(context, irp)` with `STATUS_CANCELLED`.
fn mm_audit() -> Result<(), &'static str> {
    use crate::fsrtl::exports::{
        FsRtlCheckOplock, FsRtlInitializeOplock, FsRtlOplockFsctrl, FsRtlUninitializeOplock,
    };

    use crate::syscall::nt::NtCreateSection;
    use nk_ntabi::io::{FILE_OBJECT, IRP_MJ_FILE_SYSTEM_CONTROL};
    use nk_ntabi::status::{STATUS_CANCELLED, STATUS_INVALID_PAGE_PROTECTION, STATUS_PENDING};

    // 1. NtCreateSection must reject PAGE_READWRITE | PAGE_GUARD.
    let mut h_sec = nk_ntabi::ob::Handle::NULL;
    let mut max_sz: i64 = 0x1000;
    // SAFETY: valid kernel pointers.
    let st_guard = unsafe {
        NtCreateSection(
            &raw mut h_sec,
            0x000F_001F,
            core::ptr::null(),
            &raw mut max_sz,
            0x04 | 0x100, // PAGE_READWRITE | PAGE_GUARD
            0x0800_0000,  // SEC_COMMIT
            nk_ntabi::ob::Handle::NULL,
        )
    };
    if st_guard != STATUS_INVALID_PAGE_PROTECTION {
        if !h_sec.is_null() {
            let _ = handle::close(h_sec.as_u64());
        }
        return Err("NtCreateSection accepted PAGE_GUARD");
    }

    // 2. PFN database invariants remain intact.
    crate::memory::pfn::check().map_err(|_| "PfnDb::check() failed in mm.audit")?;

    // 3. cancelling a pending async oplock waiter invokes its completion callback.
    let mut oplock: *mut c_void = core::ptr::null_mut();
    // SAFETY: local oplock slot.
    unsafe { FsRtlInitializeOplock(&raw mut oplock) };
    let mut fo_holder = core::mem::MaybeUninit::<FILE_OBJECT>::zeroed();
    let mut fo_waiter = core::mem::MaybeUninit::<FILE_OBJECT>::zeroed();
    let req_irp = crate::io::exports::IoAllocateIrp(1, 0);
    let wait_irp = crate::io::exports::IoAllocateIrp(1, 0);
    if req_irp.is_null() || wait_irp.is_null() {
        if !req_irp.is_null() {
            // SAFETY: allocated above.
            unsafe { crate::io::exports::IoFreeIrp(req_irp) };
        }
        if !wait_irp.is_null() {
            // SAFETY: allocated above.
            unsafe { crate::io::exports::IoFreeIrp(wait_irp) };
        }
        // SAFETY: initialized above.
        unsafe { FsRtlUninitializeOplock(&raw mut oplock) };
        return Err("IoAllocateIrp failed in mm.audit");
    }

    static WAIT_COMP_CALLED: AtomicBool = AtomicBool::new(false);
    static WAIT_COMP_STATUS: AtomicU32 = AtomicU32::new(0);
    WAIT_COMP_CALLED.store(false, Ordering::SeqCst);
    WAIT_COMP_STATUS.store(0, Ordering::SeqCst);

    /// # Safety
    /// Test pre-post callback for `FsRtlCheckOplock`.
    unsafe extern "C" fn test_post(_ctx: *mut c_void, _irp: *mut nk_ntabi::io::IRP) {}
    /// # Safety
    /// Test wait-complete callback verifying cancel routes through completion routine.
    unsafe extern "C" fn test_comp(_ctx: *mut c_void, irp_ptr: *mut nk_ntabi::io::IRP) {
        // SAFETY: `irp_ptr` is `wait_irp` allocated above.
        unsafe {
            WAIT_COMP_STATUS.store((*irp_ptr).IoStatus.Status as u32, Ordering::SeqCst);
        }
        WAIT_COMP_CALLED.store(true, Ordering::SeqCst);
    }

    let mut req_completed = false;
    // SAFETY: `req_irp`, `wait_irp`, `fo_holder`, `fo_waiter`, and `oplock` are live.
    let fsrtl_res: Result<(), &'static str> = (|| unsafe {
        // Advance both IRPs to stack location 1 so `IoGetCurrentIrpStackLocation` is valid.
        (*req_irp).CurrentLocation = 1;
        (*req_irp).CurrentStackLocation = req_irp.add(1).cast();
        (*(*req_irp).CurrentStackLocation).MajorFunction = IRP_MJ_FILE_SYSTEM_CONTROL;
        (*(*req_irp).CurrentStackLocation).MinorFunction = 0;
        (*(*req_irp).CurrentStackLocation).FileObject = fo_holder.as_mut_ptr();
        // FSCTL_REQUEST_OPLOCK_LEVEL_1 = 0x00090000 (Parameters[2] = FsControlCode).
        (*(*req_irp).CurrentStackLocation).Parameters[2] = 0x0009_0000;
        let st_req = FsRtlOplockFsctrl(&raw mut oplock, req_irp, 1);
        if st_req != STATUS_PENDING {
            return Err("FsRtlOplockFsctrl(LEVEL_1) did not return STATUS_PENDING");
        }

        // Trigger oplock break + async wait from a second FILE_OBJECT.
        (*wait_irp).CurrentLocation = 1;
        (*wait_irp).CurrentStackLocation = wait_irp.add(1).cast();
        (*(*wait_irp).CurrentStackLocation).MajorFunction = nk_ntabi::io::IRP_MJ_CREATE;
        (*(*wait_irp).CurrentStackLocation).FileObject = fo_waiter.as_mut_ptr();
        let st_chk = FsRtlCheckOplock(
            &raw mut oplock,
            wait_irp,
            core::ptr::null_mut(),
            test_comp as *const () as *mut c_void,
            test_post as *const () as *mut c_void,
        );
        req_completed = true;
        if st_chk != STATUS_PENDING {
            return Err("FsRtlCheckOplock did not pend async waiter");
        }
        // Cancel `wait_irp`: must invoke `test_comp` with STATUS_CANCELLED!
        let _ = crate::io::exports::IoCancelIrp(wait_irp);
        if !WAIT_COMP_CALLED.load(Ordering::SeqCst)
            || WAIT_COMP_STATUS.load(Ordering::SeqCst) != STATUS_CANCELLED as u32
        {
            return Err("Cancelled oplock async waiter bypassed completion callback");
        }
        Ok(())
    })();
    // SAFETY: uninitialize oplock and free uncompleted test IRPs.
    unsafe {
        FsRtlUninitializeOplock(&raw mut oplock);
        if !req_completed {
            crate::io::exports::IoFreeIrp(req_irp);
        }
        crate::io::exports::IoFreeIrp(wait_irp);
    }
    fsrtl_res?;

    // Audit Finding 4: Per-space TLB shootdowns skip remote IPIs when only one
    // CPU (or zero CPUs) is active in an `AddressSpace`, shoot down peers when
    // another CPU is actively running that space, and keep 64-page (256 KiB)
    // kernel cache-view unmaps from toggling `CR4.PGE`.
    {
        use crate::kcore::{smp, thread};
        use crate::process::process;
        use crate::syscall::zw;
        use nk_ntabi::status::STATUS_SUCCESS;

        const MEM_COMMIT: u32 = 0x1000;
        const MEM_RESERVE: u32 = 0x2000;
        const MEM_RELEASE: u32 = 0x8000;
        const PAGE_NOACCESS: u32 = 0x01;
        const PAGE_READONLY: u32 = 0x02;
        const PAGE_READWRITE: u32 = 0x04;

        // 1. 64-page (256 KiB) kernel VA range flush must NOT toggle CR4.PGE.
        let pge_before = crate::testhooks::global_pge_flush_count();
        crate::arch::flush_tlb_range(0xFFFF_F800_0000_0000, 64);
        if crate::testhooks::global_pge_flush_count() != pge_before {
            return Err("64-page kernel TLB flush unexpectedly toggled CR4.PGE");
        }

        // 2. Single-CPU user `AddressSpace` edits must send ZERO remote TLB IPIs.
        let proc_ref = process::create_minimal(b"tlbscope", process::system_ref(), false)
            .map_err(|_| "tlb-audit: create_minimal failed")?;
        let proc_ptr = proc_ref.as_ptr();
        let space = proc_ref.space().ok_or("tlb-audit: process has no space")?;
        let root = space.root();

        let single_res: Result<(), &'static str> =
            process::with_attached_process(&proc_ref, |_| {
                let cur = (-1isize) as *mut c_void;
                let mut base: *mut c_void = core::ptr::null_mut();
                let mut size: usize = 4 * crate::memory::PAGE_SIZE;
                // SAFETY: allocate private user pages in `tlbscope`.
                let st_a = unsafe {
                    zw::ZwAllocateVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut base,
                        0,
                        &raw mut size,
                        MEM_RESERVE | MEM_COMMIT,
                        PAGE_READWRITE,
                    )
                };
                if st_a != STATUS_SUCCESS || base.is_null() {
                    return Err("tlb-audit: ZwAllocateVirtualMemory failed");
                }
                let marker = 0xDEAD_BEEF_CAFE_BABEu64;
                let mut wr = 0usize;
                // SAFETY: fault page 0 in `tlbscope`.
                let _ = unsafe {
                    zw::ZwWriteVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        base,
                        (&raw const marker).cast(),
                        8,
                        &raw mut wr,
                    )
                };
                // Measure remote TLB IPIs across `flush_tlb_range_in(root, ...)` while
                // ONLY our CPU is attached to `tlbscope` (none of the other CPUs are).
                let ipis_before = crate::testhooks::remote_tlb_ipi_count();
                let mut old_p = 0u32;
                let mut pbase = base;
                let mut psize = crate::memory::PAGE_SIZE;
                // SAFETY: protect page 0 from RW -> RO in single-CPU space.
                let st_p = unsafe {
                    zw::ZwProtectVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut pbase,
                        &raw mut psize,
                        PAGE_READONLY,
                        &raw mut old_p,
                    )
                };
                let ipis_after = crate::testhooks::remote_tlb_ipi_count();
                if st_p != STATUS_SUCCESS {
                    return Err("tlb-audit: ZwProtectVirtualMemory failed");
                }
                if ipis_after != ipis_before {
                    return Err("tlb-audit: single-CPU user space issued remote TLB IPIs");
                }
                // Verify inactive space vs SMP peer CPU running in `tlbscope`.
                if smp::online_count() >= 2 {
                    struct PeerCtx {
                        proc_ptr: *mut process::Process,
                        ready: AtomicBool,
                        stop: AtomicBool,
                    }
                    fn peer_runner(arg: usize) {
                        // SAFETY: `arg` points to stack-pinned `PeerCtx` live until join.
                        let ctx = unsafe { &*(arg as *const PeerCtx) };
                        // SAFETY: `proc_ptr` is kept live by `proc_ref` until join.
                        let proc_r = unsafe { &*ctx.proc_ptr };
                        process::with_attached_process(proc_r, |_| {
                            ctx.ready.store(true, Ordering::Release);
                            while !ctx.stop.load(Ordering::Acquire) {
                                core::hint::spin_loop();
                            }
                        });
                    }
                    let me_cpu = crate::kcore::pcr::current_processor() as usize;
                    let other_cpu = smp::online_set()
                        .without(me_cpu)
                        .iter()
                        .next()
                        .unwrap_or(me_cpu);
                    let pctx = PeerCtx {
                        proc_ptr,
                        ready: AtomicBool::new(false),
                        stop: AtomicBool::new(false),
                    };
                    let before_th = thread::count();
                    if thread::create_on_cpu(
                        peer_runner,
                        (&raw const pctx).addr(),
                        thread::NORMAL_PRIORITY,
                        other_cpu,
                    )
                    .is_ok()
                    {
                        while !pctx.ready.load(Ordering::Acquire) {
                            thread::yield_now();
                        }
                        let ipis_smp_before = crate::testhooks::remote_tlb_ipi_count();
                        let mut pbase2 = base;
                        let mut psize2 = crate::memory::PAGE_SIZE;
                        let mut old_p2 = 0u32;
                        // SAFETY: protect page 0 to PAGE_NOACCESS while peer CPU runs `tlbscope`.
                        let st_p2 = unsafe {
                            zw::ZwProtectVirtualMemory(
                                nk_ntabi::ob::Handle::from_raw(cur),
                                &raw mut pbase2,
                                &raw mut psize2,
                                PAGE_NOACCESS,
                                &raw mut old_p2,
                            )
                        };
                        let ipis_smp_after = crate::testhooks::remote_tlb_ipi_count();
                        pctx.stop.store(true, Ordering::Release);
                        while thread::count() != before_th {
                            thread::yield_now();
                        }
                        if st_p2 != STATUS_SUCCESS {
                            return Err("tlb-audit: SMP ZwProtectVirtualMemory failed");
                        }
                        // On x86-64 (software IPIs), peer CPU must receive >= 1 remote TLB IPI.
                        #[cfg(target_arch = "x86_64")]
                        if ipis_smp_after <= ipis_smp_before {
                            return Err(
                                "tlb-audit: active peer CPU did not receive TLB shootdown IPI",
                            );
                        }
                        #[cfg(not(target_arch = "x86_64"))]
                        let _ = (ipis_smp_before, ipis_smp_after);
                    }
                }
                let _ = root;
                let mut fsz = 0usize;
                // SAFETY: release private allocation.
                let _ = unsafe {
                    zw::ZwFreeVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut base,
                        &raw mut fsz,
                        MEM_RELEASE,
                    )
                };
                Ok(())
            });
        drop(proc_ref);
        single_res?;

        // 3. PCID (x86-64) / ASID (arm64) isolation & inactive-space generation flush:
        // two processes map the exact same user VA to distinct data, bounce back
        // and forth to hit warm PCID/ASID switches, then protect proc_a while
        // detached (attached to proc_b) and verify proc_a observes no stale TLB.
        let proc_a = process::create_minimal(b"tlba", process::system_ref(), false)
            .map_err(|_| "tlb-audit: create_minimal proc_a failed")?;
        let proc_b = process::create_minimal(b"tlbb", process::system_ref(), false)
            .map_err(|_| "tlb-audit: create_minimal proc_b failed")?;
        let pcid_res: Result<(), &'static str> = (|| {
            const SHARED_VA: usize = 0x2000_0000;
            const VAL_A: u64 = 0xAAAA_AAAA_1111_1111;
            const VAL_B: u64 = 0xBBBB_BBBB_2222_2222;
            let cur = nk_ntabi::ob::Handle::from_raw((-1isize) as *mut c_void);

            let alloc_and_write = |proc_r: &process::Process,
                                   val: u64|
             -> Result<(), &'static str> {
                process::with_attached_process(proc_r, |_| {
                    let mut base = SHARED_VA as *mut c_void;
                    let mut sz = crate::memory::PAGE_SIZE;
                    // SAFETY: allocate fixed user VA in `proc_r`.
                    let st = unsafe {
                        zw::ZwAllocateVirtualMemory(
                            cur,
                            &raw mut base,
                            0,
                            &raw mut sz,
                            MEM_RESERVE | MEM_COMMIT,
                            PAGE_READWRITE,
                        )
                    };
                    if st != STATUS_SUCCESS || base.addr() != SHARED_VA {
                        return Err("tlb-audit: fixed VA allocation failed");
                    }
                    let mut wr = 0usize;
                    // SAFETY: write marker word into newly allocated user page.
                    let st_w = unsafe {
                        zw::ZwWriteVirtualMemory(cur, base, (&raw const val).cast(), 8, &raw mut wr)
                    };
                    if st_w != STATUS_SUCCESS || wr != 8 {
                        return Err("tlb-audit: write marker word failed");
                    }
                    Ok(())
                })
            };
            alloc_and_write(&proc_a, VAL_A)?;
            alloc_and_write(&proc_b, VAL_B)?;

            let (tag_enabled, fast_before, _) = crate::testhooks::tlb_id_stats();
            let range = crate::memory::user::UserRange::new(SHARED_VA, 8)
                .ok_or("tlb-audit: invalid user range")?;
            for _ in 0..4 {
                let got_a = process::with_attached_process(&proc_a, |_| {
                    let mut buf = [0u8; 8];
                    crate::memory::user::copy_from_user(&mut buf, range)
                        .map(|()| u64::from_le_bytes(buf))
                });
                let got_b = process::with_attached_process(&proc_b, |_| {
                    let mut buf = [0u8; 8];
                    crate::memory::user::copy_from_user(&mut buf, range)
                        .map(|()| u64::from_le_bytes(buf))
                });
                if got_a != Ok(VAL_A) || got_b != Ok(VAL_B) {
                    return Err("tlb-audit: PCID/ASID cross-process TLB aliasing detected");
                }
            }
            let (_, fast_after, _) = crate::testhooks::tlb_id_stats();
            if tag_enabled && fast_after <= fast_before {
                return Err("tlb-audit: warm PCID/ASID switches did not advance fast counter");
            }

            // While attached to `proc_b` (`proc_a` stays warm in PCID/ASID),
            // downgrade `proc_a`'s page through a handle to `proc_a` without
            // switching to `proc_a`.
            // SAFETY: `proc_a` is a live `Process` object owned by this scope.
            let handle_a =
                unsafe { crate::object::handle::open(proc_a.as_ptr().cast(), 0x001F_FFFF) }
                    .map_err(|_| "tlb-audit: open handle to proc_a failed")?;
            let prot_res = process::with_attached_process(&proc_b, |_| {
                let mut pbase = SHARED_VA as *mut c_void;
                let mut psize = crate::memory::PAGE_SIZE;
                let mut old_p = 0u32;
                // SAFETY: valid kernel handle to `proc_a` and local out pointers.
                let st = unsafe {
                    zw::ZwProtectVirtualMemory(
                        nk_ntabi::ob::Handle::from_u64(handle_a),
                        &raw mut pbase,
                        &raw mut psize,
                        PAGE_NOACCESS,
                        &raw mut old_p,
                    )
                };
                if st != STATUS_SUCCESS {
                    Err("tlb-audit: detached protect of proc_a failed")
                } else {
                    Ok(())
                }
            });
            crate::object::handle::close(handle_a);
            prot_res?;

            // Switch back to `proc_a`: direct hardware load via `copy_from_user`
            // MUST fault (no stale warm PCID/ASID TLB entry may survive), and
            // on x86-64 PCID the switch MUST clear `CR3.NOFLUSH` (incrementing
            // the flushing-switch counter) because `proc_a`'s TLB gen bumped.
            let (_, _, slow_before_reenter) = crate::testhooks::tlb_id_stats();
            let read_after = process::with_attached_process(&proc_a, |_| {
                let mut buf = [0u8; 8];
                crate::memory::user::copy_from_user(&mut buf, range)
            });
            let (_, _, slow_after_reenter) = crate::testhooks::tlb_id_stats();
            #[cfg(target_arch = "x86_64")]
            if tag_enabled && slow_after_reenter <= slow_before_reenter {
                return Err(
                    "tlb-audit: detached PAGE_NOACCESS did not force a PCID flush on re-entry",
                );
            }
            #[cfg(not(target_arch = "x86_64"))]
            let _ = (slow_before_reenter, slow_after_reenter);
            if read_after.is_ok() {
                return Err("tlb-audit: stale warm PCID/ASID TLB survived detached PAGE_NOACCESS");
            }

            // On x86-64 PCID, verify two additional security invariants:
            // (a) Flushing a System user-half VA while attached to a user
            //     process forces a PCID 0 flush when switching back to System.
            // (b) Flushing a non-global session VA while on System forces a
            //     PCID flush when switching back to a warm user process.
            #[cfg(target_arch = "x86_64")]
            if tag_enabled {
                let mut slow_before_sys = 0u64;
                process::with_attached_process(&proc_b, |_| {
                    crate::arch::flush_tlb_range_in(
                        crate::arch::kernel_address_space_pa(),
                        0x1000_0000,
                        1,
                    );
                    slow_before_sys = crate::testhooks::tlb_id_stats().2;
                });
                let slow_after_sys = crate::testhooks::tlb_id_stats().2;
                if slow_after_sys <= slow_before_sys {
                    return Err(
                        "tlb-audit: System user-half flush did not force PCID 0 flush on return",
                    );
                }

                // Warm `proc_b`, flush a session VA while back in System, and
                // confirm re-entering `proc_b` flushes its warm PCID.
                crate::arch::flush_tlb_page(crate::memory::session::SESSION_VIEW_BASE);
                let slow_before_sess = crate::testhooks::tlb_id_stats().2;
                process::with_attached_process(&proc_b, |_| {});
                let slow_after_sess = crate::testhooks::tlb_id_stats().2;
                if slow_after_sess <= slow_before_sess {
                    return Err(
                        "tlb-audit: session-space flush did not force warm PCID flush on switch",
                    );
                }
            }
            Ok(())
        })();
        drop(proc_b);
        drop(proc_a);
        pcid_res?;
    }

    // Phase 5E (Audit Finding 3): emergency paging reserves (frame + pool) and
    // parallel SMP sharded pool + per-CPU frame-magazine stress.
    {
        use crate::kcore::{smp, thread};
        use crate::memory::{PAGE_SIZE, pfn, pool};
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // 1. Emergency paging frame reserve draw & automatic refill on free.
        crate::testhooks::drain_frame_caches();
        let res_before = crate::testhooks::paging_frame_reserve_len();
        if res_before == 0 {
            return Err("mm-audit: emergency paging frame reserve is empty");
        }
        let Some(rpa) = crate::testhooks::take_from_paging_reserve_only() else {
            return Err("mm-audit: paging frame reserve draw failed");
        };
        if crate::testhooks::paging_frame_reserve_len() + 1 != res_before {
            crate::testhooks::free_cached_frame(rpa);
            return Err("mm-audit: paging frame reserve count did not decrement");
        }
        crate::testhooks::free_cached_frame(rpa);
        crate::testhooks::drain_frame_caches();
        if crate::testhooks::paging_frame_reserve_len() != res_before {
            return Err("mm-audit: paging frame reserve did not refill on free");
        }

        // 2. Emergency paging pool reserve draw, metadata lookup, overrun/dup rejection, and free.
        const RTAG: u32 = u32::from_le_bytes(*b"PgRv");
        let usage_before = pool::usage_excluding_workers();
        let p1 = crate::testhooks::alloc_from_paging_reserve_only(256, RTAG);
        let p2 = crate::testhooks::alloc_from_paging_reserve_only(1024, RTAG ^ 1);
        if p1.is_null() || p2.is_null() {
            return Err("mm-audit: paging pool reserve allocation failed");
        }
        if pool::info(p1.addr()) != Some((256, RTAG))
            || pool::info(p2.addr()) != Some((1024, RTAG ^ 1))
        {
            return Err("mm-audit: paging pool reserve info mismatch");
        }
        // SAFETY: verify interior pointer rejection on reserve block.
        if unsafe { pool::free(p1.wrapping_add(16)) } != Err(pool::PoolError::NotAllocated) {
            return Err("mm-audit: paging pool reserve accepted interior free");
        }
        // SAFETY: `p1` and `p2` are uniquely owned reserve allocations.
        let f1 = unsafe { pool::free(p1) };
        // SAFETY: `p2` is a uniquely owned reserve allocation.
        let f2 = unsafe { pool::free(p2) };
        if f1 != Ok((256, RTAG)) || f2 != Ok((1024, RTAG ^ 1)) {
            return Err("mm-audit: paging pool reserve free returned wrong size/tag");
        }
        // SAFETY: verify double-free rejection on reserve block.
        if unsafe { pool::free(p1) } != Err(pool::PoolError::NotAllocated) {
            return Err("mm-audit: paging pool reserve accepted double free");
        }
        if pool::usage_excluding_workers() != usage_before {
            return Err("mm-audit: paging pool reserve leaked usage");
        }

        // 3. Parallel SMP stress across sharded small pool and per-CPU frame magazines.
        let mut online = [0usize; 16];
        let mut n_online = 0usize;
        for cpu in smp::online_set().iter() {
            if n_online < online.len() {
                online[n_online] = cpu;
                n_online += 1;
            }
        }
        let n_workers = n_online.clamp(2, 4);
        let frames_plus_pool_before = crate::memory::free_frame_count() + pool::frames();
        let pool_before = pool::usage_excluding_workers();
        struct StressCtx {
            failed: AtomicBool,
            done: AtomicUsize,
        }
        fn stress_worker(arg: usize) {
            const STAG: u32 = u32::from_le_bytes(*b"ShRd");
            // SAFETY: `arg` points to stack-pinned `StressCtx` live until join.
            let ctx = unsafe { &*(arg as *const StressCtx) };
            let mut ptrs = [core::ptr::null_mut::<u8>(); 16];
            for round in 0..16usize {
                for (i, slot) in ptrs.iter_mut().enumerate() {
                    let sz = 32 + ((round + i) % 8) * 48;
                    let p = pool::alloc(sz, STAG);
                    if p.is_null() {
                        ctx.failed.store(true, Ordering::Release);
                        break;
                    }
                    // SAFETY: freshly allocated `sz`-byte block.
                    unsafe { core::ptr::write_bytes(p, (i as u8) ^ 0x5A, sz) };
                    *slot = p;
                }
                for slot in &mut ptrs {
                    let p = core::mem::replace(slot, core::ptr::null_mut());
                    if !p.is_null() {
                        // SAFETY: uniquely owned block allocated above.
                        if unsafe { pool::free(p) }.is_err() {
                            ctx.failed.store(true, Ordering::Release);
                        }
                    }
                }
                // Exercise sharded `LARGE_SHARDS`, `EXEC_SHARDS`, and `EXEC_LARGE_SHARDS` concurrently.
                let lp = pool::alloc(2 * PAGE_SIZE, STAG);
                let ex_sm = pool::alloc_exec(128, STAG);
                let ex_lg = pool::alloc_exec(2 * PAGE_SIZE, STAG);
                if lp.is_null() || ex_sm.is_null() || ex_lg.is_null() {
                    ctx.failed.store(true, Ordering::Release);
                } else {
                    if pool::info(lp.addr()) != Some((2 * PAGE_SIZE, STAG))
                        || pool::info(ex_sm.addr()) != Some((128, STAG))
                        || pool::info(ex_lg.addr()) != Some((2 * PAGE_SIZE, STAG))
                    {
                        ctx.failed.store(true, Ordering::Release);
                    }
                    // SAFETY: uniquely owned large block allocated above.
                    let lp_err = unsafe { pool::free(lp) }.is_err();
                    // SAFETY: uniquely owned small RWX block allocated above.
                    let sm_err = unsafe { pool::free(ex_sm) }.is_err();
                    // SAFETY: uniquely owned large RWX block allocated above.
                    let lg_err = unsafe { pool::free(ex_lg) }.is_err();
                    if lp_err || sm_err || lg_err {
                        ctx.failed.store(true, Ordering::Release);
                    }
                }
                for _ in 0..8 {
                    let Some(pa) = crate::testhooks::alloc_cached_frame() else {
                        ctx.failed.store(true, Ordering::Release);
                        break;
                    };
                    // SAFETY: uniquely owned 4 KiB frame in direct map.
                    unsafe {
                        crate::memory::phys_to_virt(pa).write(0xA5);
                        crate::memory::phys_to_virt(pa)
                            .add(PAGE_SIZE - 1)
                            .write(0x5A);
                    }
                    crate::testhooks::free_cached_frame(pa);
                }
            }
            ctx.done.fetch_add(1, Ordering::Release);
        }
        let sctx = StressCtx {
            failed: AtomicBool::new(false),
            done: AtomicUsize::new(0),
        };
        let before_th = thread::count();
        let mut spawned = 0usize;
        for i in 0..n_workers {
            let cpu = online[i % n_online];
            if thread::create_on_cpu(
                stress_worker,
                (&raw const sctx).addr(),
                thread::NORMAL_PRIORITY,
                cpu,
            )
            .is_ok()
            {
                spawned += 1;
            }
        }
        while sctx.done.load(Ordering::Acquire) < spawned {
            thread::yield_now();
        }
        while thread::count() != before_th {
            thread::yield_now();
        }
        if spawned != n_workers || sctx.failed.load(Ordering::Acquire) {
            return Err("mm-audit: SMP sharded pool / frame-magazine stress failed");
        }
        pool::check().map_err(|_| "mm-audit: pool::check failed after SMP stress")?;
        pfn::check().map_err(|_| "mm-audit: pfn::check failed after SMP stress")?;
        if pool::usage_excluding_workers() != pool_before {
            return Err("mm-audit: pool usage leaked across SMP stress");
        }
        let frames_plus_pool_after = crate::memory::free_frame_count() + pool::frames();
        if frames_plus_pool_after != frames_plus_pool_before {
            return Err("mm-audit: physical frames leaked across SMP stress");
        }
    }

    // Phase 5G-4 (Smaller Defects):
    // 1. `MEM_LARGE_PAGES` must fail closed with `STATUS_NOT_SUPPORTED`.
    // 2. Executable non-paged pool (`POOL_FLAG_NON_PAGED_EXECUTE` / `NonPagedPoolExecute`)
    //    must return genuinely RWX executable memory while `POOL_FLAG_NON_PAGED` stays NX.
    {
        use crate::memory::exports::{ExAllocatePool2, ExFreePoolWithTag};
        use crate::memory::{PAGE_SIZE, map, pool};
        use crate::syscall::zw;
        use nk_ntabi::ob::Handle;
        use nk_ntabi::status::STATUS_NOT_SUPPORTED;

        const MEM_COMMIT: u32 = 0x1000;
        const MEM_RESERVE: u32 = 0x2000;
        const MEM_LARGE_PAGES: u32 = 0x2000_0000;
        const PAGE_READWRITE: u32 = 0x04;
        const POOL_FLAG_NON_PAGED: u64 = 0x40;
        const POOL_FLAG_NON_PAGED_EXECUTE: u64 = 0x80;
        const ETAG: u32 = u32::from_le_bytes(*b"ExPl");

        let mut base = core::ptr::null_mut();
        let mut region = 2 * 1024 * 1024usize; // 2 MiB
        // SAFETY: kernel-mode call testing fail-closed `MEM_LARGE_PAGES`.
        let st_lp = unsafe {
            zw::ZwAllocateVirtualMemory(
                Handle::from_u64(u64::MAX),
                &raw mut base,
                0,
                &raw mut region,
                MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES,
                PAGE_READWRITE,
            )
        };
        if st_lp != STATUS_NOT_SUPPORTED {
            return Err("mm-audit: MEM_LARGE_PAGES did not fail closed with STATUS_NOT_SUPPORTED");
        }

        let usage_before = pool::usage_excluding_workers();
        let small_x = ExAllocatePool2(POOL_FLAG_NON_PAGED_EXECUTE, 64, ETAG);
        let large_x = ExAllocatePool2(POOL_FLAG_NON_PAGED_EXECUTE, PAGE_SIZE, ETAG);
        let small_nx = ExAllocatePool2(POOL_FLAG_NON_PAGED, 64, ETAG);
        if small_x.is_null() || large_x.is_null() || small_nx.is_null() {
            return Err("mm-audit: ExAllocatePool2 exec/nx allocation failed");
        }
        let small_prot = map::lookup_prot(small_x.addr() as u64);
        let large_prot = map::lookup_prot(large_x.addr() as u64);
        if !small_prot.is_some_and(|(_, p)| p.write && p.exec)
            || !large_prot.is_some_and(|(_, p)| p.write && p.exec)
        {
            // SAFETY: uniquely owned allocations freed on error.
            unsafe {
                ExFreePoolWithTag(small_x, ETAG);
                ExFreePoolWithTag(large_x, ETAG);
                ExFreePoolWithTag(small_nx, ETAG);
            }
            return Err("mm-audit: POOL_FLAG_NON_PAGED_EXECUTE returned non-RWX memory");
        }
        if map::is_dynamic_va(small_nx.addr() as u64) {
            // SAFETY: uniquely owned allocations freed on error.
            unsafe {
                ExFreePoolWithTag(small_x, ETAG);
                ExFreePoolWithTag(large_x, ETAG);
                ExFreePoolWithTag(small_nx, ETAG);
            }
            return Err("mm-audit: POOL_FLAG_NON_PAGED unexpectedly used dynamic RWX pool");
        }
        // Write a tiny `ret` stub into both small and large executable pool blocks and execute them.
        for block in [small_x, large_x] {
            #[cfg(target_arch = "x86_64")]
            {
                // `mov eax, 0x42; ret`
                const CODE: [u8; 6] = [0xB8, 0x42, 0x00, 0x00, 0x00, 0xC3];
                // SAFETY: `block` is >= 64 bytes of freshly allocated RWX pool memory.
                unsafe {
                    core::ptr::copy_nonoverlapping(CODE.as_ptr(), block.cast::<u8>(), CODE.len())
                };
            }
            #[cfg(target_arch = "aarch64")]
            {
                // `mov w0, #0x42; ret`
                const CODE: [u32; 2] = [0x5280_0840, 0xD65F_03C0];
                // SAFETY: `block` is >= 64 bytes of freshly allocated RWX pool memory.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        CODE.as_ptr().cast::<u8>(),
                        block.cast::<u8>(),
                        size_of_val(&CODE),
                    );
                }
                crate::arch::sync_icache(block.addr(), 8);
            }
            // SAFETY: `block` holds a valid self-contained `extern "C" fn() -> u32` stub in RWX pool.
            let f: extern "C" fn() -> u32 = unsafe { core::mem::transmute(block) };
            if f() != 0x42 {
                // SAFETY: uniquely owned allocations freed on error.
                unsafe {
                    ExFreePoolWithTag(small_x, ETAG);
                    ExFreePoolWithTag(large_x, ETAG);
                    ExFreePoolWithTag(small_nx, ETAG);
                }
                return Err("mm-audit: executable pool stub returned wrong value");
            }
        }
        // SAFETY: uniquely owned blocks allocated above.
        unsafe {
            ExFreePoolWithTag(small_x, ETAG);
            ExFreePoolWithTag(large_x, ETAG);
            ExFreePoolWithTag(small_nx, ETAG);
        }
        // `ExAllocatePool2`: cache-aligned, quota, and session flags.
        const POOL_FLAG_USE_QUOTA: u64 = 0x1;
        const POOL_FLAG_SESSION: u64 = 0x4;
        const POOL_FLAG_CACHE_ALIGNED: u64 = 0x8;
        const POOL_FLAG_PAGED: u64 = 0x100;
        const POOL_FLAG_SPECIAL_POOL: u64 = 1u64 << 32;
        const UNKNOWN_REQUIRED_FLAG: u64 = 1u64 << 20;
        const NON_PAGED_POOL_NX_CACHE_ALIGNED: u32 = 516;
        let aligned_nx = ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_CACHE_ALIGNED, 40, ETAG);
        let aligned_x = ExAllocatePool2(
            POOL_FLAG_NON_PAGED_EXECUTE | POOL_FLAG_CACHE_ALIGNED,
            40,
            ETAG,
        );
        let sess_q = ExAllocatePool2(
            POOL_FLAG_PAGED | POOL_FLAG_USE_QUOTA | POOL_FLAG_SESSION,
            48,
            ETAG,
        );
        // Optional high-32 flags must be ignored rather than failing or
        // bugchecking; unknown low-32 required flags must return null.
        let opt_ok = ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_SPECIAL_POOL, 40, ETAG);
        let bad_req = ExAllocatePool2(POOL_FLAG_NON_PAGED | UNKNOWN_REQUIRED_FLAG, 40, ETAG);
        let legacy_ca = crate::memory::exports::ExAllocatePoolWithTag(
            NON_PAGED_POOL_NX_CACHE_ALIGNED,
            128,
            ETAG,
        );
        let quota_ca = crate::memory::exports::ExAllocatePoolWithQuotaTag(
            NON_PAGED_POOL_NX_CACHE_ALIGNED | 0x8, // POOL_QUOTA_FAIL_INSTEAD_OF_RAISE
            128,
            ETAG,
        );
        if aligned_nx.is_null()
            || aligned_x.is_null()
            || sess_q.is_null()
            || opt_ok.is_null()
            || !bad_req.is_null()
            || legacy_ca.is_null()
            || quota_ca.is_null()
        {
            // SAFETY: free any non-null allocations before failing.
            unsafe {
                for p in [
                    aligned_nx, aligned_x, sess_q, opt_ok, bad_req, legacy_ca, quota_ca,
                ] {
                    if !p.is_null() {
                        ExFreePoolWithTag(p, ETAG);
                    }
                }
            }
            return Err("mm-audit: ExAllocatePool2/cache-aligned pool flags check failed");
        }
        let mut qch = 1u8;
        // SAFETY: `aligned_nx` is a live pool block and `qch` is writable.
        let bsz = unsafe { crate::memory::exports::ExQueryPoolBlockSize(aligned_nx, &raw mut qch) };
        let aligned_ok = aligned_nx.addr().is_multiple_of(64)
            && aligned_x.addr().is_multiple_of(64)
            && legacy_ca.addr().is_multiple_of(64)
            && quota_ca.addr().is_multiple_of(64)
            && bsz == 40
            && qch == 0
            && map::lookup_prot(aligned_x.addr() as u64).is_some_and(|(_, p)| p.write && p.exec);
        // SAFETY: uniquely owned allocations freed unconditionally.
        unsafe {
            ExFreePoolWithTag(aligned_nx, ETAG);
            ExFreePoolWithTag(aligned_x, ETAG);
            ExFreePoolWithTag(sess_q, ETAG);
            ExFreePoolWithTag(opt_ok, ETAG);
            ExFreePoolWithTag(legacy_ca, ETAG);
            ExFreePoolWithTag(quota_ca, ETAG);
        }
        if !aligned_ok {
            return Err("mm-audit: ExAllocatePool2 cache-aligned/exec invariants failed");
        }
        pool::check().map_err(|_| "mm-audit: pool::check failed after exec pool test")?;
        if pool::usage_excluding_workers() != usage_before {
            return Err("mm-audit: executable pool leaked usage");
        }

        // `MmMapViewInSystemSpaceEx`: non-zero `section_offset` maps the
        // requested page offset and writes the page-aligned offset back.
        use nk_ntabi::status::STATUS_SUCCESS;
        let mut sec_typed: *mut crate::memory::section::Section = core::ptr::null_mut();
        let mut max_sz: i64 = (2 * PAGE_SIZE) as i64;
        // SAFETY: valid kernel pointers for a 2-page committed pagefile section.
        let st_sec = unsafe {
            crate::memory::exports::MmCreateSection(
                &raw mut sec_typed,
                0x000F_001F,
                core::ptr::null_mut(),
                &raw mut max_sz,
                0x04,        // PAGE_READWRITE
                0x0800_0000, // SEC_COMMIT
                nk_ntabi::ob::Handle::NULL,
                core::ptr::null_mut(),
            )
        };
        if st_sec != STATUS_SUCCESS || sec_typed.is_null() {
            return Err("mm-audit: MmCreateSection failed for MmMapViewInSystemSpaceEx");
        }
        let mut base0: *mut c_void = core::ptr::null_mut();
        let mut sz0: usize = 2 * PAGE_SIZE;
        // SAFETY: `sec_typed` is a live section object.
        let st_m0 = unsafe {
            crate::memory::exports::MmMapViewInSystemSpace(sec_typed, &raw mut base0, &raw mut sz0)
        };
        if st_m0 != STATUS_SUCCESS || base0.is_null() {
            // SAFETY: release section reference on failure.
            unsafe { ObfDereferenceObject(sec_typed.cast()) };
            return Err("mm-audit: MmMapViewInSystemSpace failed");
        }
        const PAGE1_MAGIC: u64 = 0x5150_5359_5345_5831;
        // SAFETY: `base0` maps 2 RW pages exclusively owned by this test.
        unsafe {
            base0
                .cast::<u8>()
                .wrapping_add(PAGE_SIZE)
                .cast::<u64>()
                .write_unaligned(PAGE1_MAGIC);
            let _ = crate::memory::exports::MmUnmapViewInSystemSpace(base0);
        }
        let mut base1: *mut c_void = core::ptr::null_mut();
        let mut sz1: usize = PAGE_SIZE - 0x123;
        let mut off1: i64 = (PAGE_SIZE + 0x123) as i64;
        // SAFETY: `sec_typed` is a live section; `off1` rounds down to PAGE_SIZE
        // and `sz1 + delta` rounds up to PAGE_SIZE within the 2-page section.
        let st_m1 = unsafe {
            crate::memory::exports::MmMapViewInSystemSpaceEx(
                sec_typed,
                &raw mut base1,
                &raw mut sz1,
                &raw mut off1,
                0,
            )
        };
        // Unaligned offset + full PAGE_SIZE exceeds the 2-page section once
        // the sub-page offset delta is accounted for.
        let mut ovf_base: *mut c_void = core::ptr::null_mut();
        let mut ovf_sz: usize = PAGE_SIZE;
        let mut ovf_off: i64 = (PAGE_SIZE + 0x123) as i64;
        // SAFETY: valid kernel pointers; expected STATUS_INVALID_VIEW_SIZE.
        let st_ovf = unsafe {
            crate::memory::exports::MmMapViewInSystemSpaceEx(
                sec_typed,
                &raw mut ovf_base,
                &raw mut ovf_sz,
                &raw mut ovf_off,
                0,
            )
        };
        let mut bad_off: i64 = -4096;
        let mut bad_base: *mut c_void = core::ptr::null_mut();
        let mut bad_sz: usize = PAGE_SIZE;
        // SAFETY: negative offset must fail with STATUS_INVALID_PARAMETER.
        let st_bad = unsafe {
            crate::memory::exports::MmMapViewInSystemSpaceEx(
                sec_typed,
                &raw mut bad_base,
                &raw mut bad_sz,
                &raw mut bad_off,
                0,
            )
        };
        let ex_ok = if st_m1 == STATUS_SUCCESS && !base1.is_null() {
            // SAFETY: `base1` maps 1 RW page starting at section page 1.
            let got = unsafe { base1.cast::<u64>().read_unaligned() };
            let st_u1 = crate::memory::exports::MmUnmapViewInSystemSpace(base1);
            st_u1 == STATUS_SUCCESS
                && sz1 == PAGE_SIZE
                && off1 == PAGE_SIZE as i64
                && got == PAGE1_MAGIC
                && st_ovf == nk_ntabi::status::STATUS_INVALID_VIEW_SIZE
                && st_bad == nk_ntabi::status::STATUS_INVALID_PARAMETER
        } else {
            false
        };
        // SAFETY: release section object owned by this test.
        unsafe { ObfDereferenceObject(sec_typed.cast()) };
        if !ex_ok {
            return Err("mm-audit: MmMapViewInSystemSpaceEx non-zero offset check failed");
        }
    }
    Ok(())
}

/// Regression test for Commit 6.
fn ps_audit() -> Result<(), &'static str> {
    use crate::kcore::thread;
    use crate::object::{handle, object};
    use crate::process::process;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, Ordering};
    use nk_ntabi::io::KERNEL_MODE;
    use nk_ntabi::status::*;

    // 1. `create_unstarted` must NOT publish into `PspCidTable` until `begin`,
    //    and `discard` must reclaim cleanly without publishing.
    fn noop(_arg: usize) {}
    let unstarted = thread::create_unstarted(noop, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)
        .map_err(|_| "create_unstarted failed in ps.audit")?;
    let tid = unstarted.cid()[1];
    let mut looked_up: *mut thread::Thread = core::ptr::null_mut();
    // SAFETY: local output pointer.
    let lookup_st = unsafe {
        crate::process::exports::PsLookupThreadByThreadId(
            core::ptr::with_exposed_provenance_mut(tid as usize),
            &raw mut looked_up,
        )
    };
    unstarted.discard();
    drop(unstarted);
    if lookup_st == STATUS_SUCCESS {
        if !looked_up.is_null() {
            // SAFETY: balance unexpected lookup ref.
            unsafe { object::dereference(looked_up.cast()) };
        }
        return Err("create_unstarted published CID before begin()");
    }

    // 2. Process priority class round-trip & exit synchronization rundown.
    let test_proc = process::create_minimal(b"psaudit", process::system_ref(), false)
        .map_err(|_| "create_minimal failed in ps.audit")?;
    // SAFETY: `test_proc` is a live `PROCESS_TYPE` object.
    unsafe {
        if crate::process::exports::PsGetProcessPriorityClass(test_proc.as_ptr()) != 2 {
            return Err("default PsGetProcessPriorityClass != 2");
        }
        crate::process::exports::PsSetProcessPriorityClass(test_proc.as_ptr(), 3);
        if crate::process::exports::PsGetProcessPriorityClass(test_proc.as_ptr()) != 3 {
            return Err("PsSetProcessPriorityClass did not persist value");
        }
    }
    // Acquire exit synchronization, spawn a thread to run `wait_exit_rundown`,
    // confirm rundown blocks until we release, and verify post-rundown acquire fails.
    static RUNDOWN_DONE: AtomicBool = AtomicBool::new(false);
    RUNDOWN_DONE.store(false, Ordering::SeqCst);
    fn rundown_waiter(proc_addr: usize) {
        let p = core::ptr::with_exposed_provenance_mut::<process::Process>(proc_addr);
        // SAFETY: `p` is pinned by an OB reference until `rundown_waiter` completes.
        unsafe { &*p }.wait_exit_rundown();
        RUNDOWN_DONE.store(true, Ordering::Release);
    }
    // SAFETY: `test_proc` is live.
    if unsafe { crate::process::exports::PsAcquireProcessExitSynchronization(test_proc.as_ptr()) }
        != STATUS_SUCCESS
    {
        return Err("PsAcquireProcessExitSynchronization failed on live process");
    }
    let waiter = thread::create_referenced(
        rundown_waiter,
        test_proc.as_ptr().addr(),
        thread::NORMAL_PRIORITY,
        thread::ANYWHERE,
    )
    .map_err(|_| "create_referenced failed in ps.audit")?;
    for _ in 0..8 {
        thread::yield_now();
    }
    if RUNDOWN_DONE.load(Ordering::Acquire) {
        // SAFETY: balance acquire and waiter ref before returning error.
        unsafe {
            crate::process::exports::PsReleaseProcessExitSynchronization(test_proc.as_ptr());
            object::dereference(waiter.cast());
        }
        return Err("wait_exit_rundown completed while exit sync was held");
    }
    // SAFETY: release our hold so `rundown_waiter` unblocks, then wait for `waiter`.
    unsafe {
        crate::process::exports::PsReleaseProcessExitSynchronization(test_proc.as_ptr());
        let _ = crate::kcore::wait::wait(Some(waiter.cast()), None);
        object::dereference(waiter.cast());
    }
    if !RUNDOWN_DONE.load(Ordering::Acquire) {
        return Err("wait_exit_rundown did not finish after release");
    }
    // Subsequent acquire on a drained process must return STATUS_PROCESS_IS_TERMINATING.
    // SAFETY: `test_proc` is still live via `ObRef`.
    let late_st =
        unsafe { crate::process::exports::PsAcquireProcessExitSynchronization(test_proc.as_ptr()) };
    if late_st != STATUS_PROCESS_IS_TERMINATING {
        if late_st == STATUS_SUCCESS {
            // SAFETY: balance unexpected acquire.
            unsafe {
                crate::process::exports::PsReleaseProcessExitSynchronization(test_proc.as_ptr())
            };
        }
        return Err("PsAcquireProcessExitSynchronization succeeded after rundown");
    }

    // 3. `NtManagePartition` & `NtPlugPlayControl` input validation.
    // SAFETY: null pointers with 0 length.
    let bad_part_cls = unsafe {
        crate::syscall::nt::NtManagePartition(
            nk_ntabi::ob::Handle::NULL,
            nk_ntabi::ob::Handle::NULL,
            99,
            core::ptr::null_mut(),
            0,
        )
    };
    if bad_part_cls != STATUS_INVALID_INFO_CLASS {
        return Err("NtManagePartition accepted out-of-range class");
    }
    // SAFETY: bogus handle value.
    let bad_part_h = unsafe {
        crate::syscall::nt::NtManagePartition(
            nk_ntabi::ob::Handle::from_usize(0x7FFC),
            nk_ntabi::ob::Handle::NULL,
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    if bad_part_h != STATUS_INVALID_HANDLE {
        return Err("NtManagePartition accepted invalid target handle");
    }
    // SAFETY: null buffer with 0 length.
    let bad_pnp = unsafe { crate::syscall::nt::NtPlugPlayControl(0xFF, core::ptr::null_mut(), 0) };
    if bad_pnp != STATUS_INVALID_PARAMETER {
        return Err("NtPlugPlayControl accepted out-of-range class");
    }
    // SAFETY: null buffer with 0 length; valid class must report STATUS_NOT_IMPLEMENTED.
    let unimpl_pnp = unsafe { crate::syscall::nt::NtPlugPlayControl(0, core::ptr::null_mut(), 0) };
    if unimpl_pnp != STATUS_NOT_IMPLEMENTED {
        return Err("NtPlugPlayControl returned fake success for unimplemented class");
    }

    // 4. `SystemBootGraphicsInformation` and `SystemConsoleInformation`
    //    require privilege in `UserMode`.
    let unpriv_tok =
        crate::security::token::create(crate::lib::security::token::Token::anonymous())
            .ok_or("failed to create anonymous token in ps.audit")?;
    let cur_thread = thread::CurrentThread::current().ptr();
    let sec10_res: Result<(), &'static str> = crate::testhooks::with_user_previous_mode(|| {
        // SAFETY: `cur_thread` and `unpriv_tok` are live.
        let imp_st = unsafe {
            crate::security::exports::PsImpersonateClient(
                cur_thread.cast(),
                unpriv_tok.as_ptr(),
                0,
                0,
                2, /* SecurityImpersonation */
            )
        };
        if imp_st != STATUS_SUCCESS {
            return Err("PsImpersonateClient failed in ps.audit");
        }
        // SAFETY: testing UserMode privilege check (null/0 skips staging copy).
        let st_bg = unsafe {
            crate::syscall::nt::NtQuerySystemInformation(
                nk_ntabi::sysinfo::SYSTEM_BOOT_GRAPHICS_INFORMATION_CLASS,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
            )
        };
        if st_bg != STATUS_PRIVILEGE_NOT_HELD {
            return Err("SystemBootGraphicsInformation allowed unprivileged UserMode");
        }
        // SAFETY: testing UserMode privilege check on class 132.
        let st_con =
            unsafe { crate::syscall::nt::NtSetSystemInformation(132, core::ptr::null_mut(), 0) };
        if st_con != STATUS_PRIVILEGE_NOT_HELD {
            return Err("SystemConsoleInformation allowed unprivileged UserMode");
        }
        Ok(())
    });
    crate::security::exports::PsRevertToSelf();
    sec10_res?;

    // 5. `ProcessTlsInformation` rejects foreign process and OOB `OP_REPLACE_INDEX`.
    const PROCESS_TLS_INFORMATION_CLASS: u32 = 35;
    let mut tls_hdr = [0u8; 16];
    // operation = OP_REPLACE_INDEX (0), count = 0, index = 5000 (>= MAX_TLS_SLOTS = 4096).
    tls_hdr[12..16].copy_from_slice(&5000u32.to_le_bytes());
    // SAFETY: kernel-mode buffer on stack.
    let st_oob_tls = unsafe {
        crate::syscall::nt::NtSetInformationProcess(
            nk_ntabi::ob::Handle::CURRENT_PROCESS,
            PROCESS_TLS_INFORMATION_CLASS,
            tls_hdr.as_mut_ptr().cast(),
            tls_hdr.len() as u32,
        )
    };
    if st_oob_tls != STATUS_INVALID_PARAMETER {
        return Err("ProcessTlsInformation(OP_REPLACE_INDEX) accepted OOB index");
    }
    // Open handle to `test_proc` (foreign process) and confirm `ProcessTlsInformation` rejects it.
    // SAFETY: `test_proc` is a live `PROCESS_TYPE` object.
    let other_h = unsafe {
        handle::open_with(
            test_proc.as_ptr().cast(),
            0x001F_FFFF,
            crate::lib::object::handles::Attributes::default(),
            true,
        )
    }
    .map_err(|_| "open_with failed for test_proc in ps.audit")?;
    tls_hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
    // SAFETY: kernel-mode buffer on stack.
    let st_foreign_tls = unsafe {
        crate::syscall::nt::NtSetInformationProcess(
            nk_ntabi::ob::Handle::from_raw(other_h as *mut c_void),
            PROCESS_TLS_INFORMATION_CLASS,
            tls_hdr.as_mut_ptr().cast(),
            tls_hdr.len() as u32,
        )
    };
    handle::close(other_h);
    if st_foreign_tls != STATUS_ACCESS_DENIED {
        return Err("ProcessTlsInformation allowed targeting a foreign process");
    }

    // 6. `ThreadZeroTlsCell` validates slot bounds (< 1088) and succeeds on valid slot.
    let bad_slot = 1088u32;
    // SAFETY: kernel-mode stack variable.
    let st_bad_slot = unsafe {
        crate::syscall::nt::NtSetInformationThread(
            nk_ntabi::ob::Handle::from_raw((usize::MAX - 1) as *mut c_void),
            10,
            (&raw const bad_slot).cast(),
            4,
        )
    };
    if st_bad_slot != STATUS_INVALID_PARAMETER {
        return Err("ThreadZeroTlsCell accepted slot >= 1088");
    }
    let ok_slot = 0u32;
    // SAFETY: kernel-mode stack variable.
    let st_ok_slot = unsafe {
        crate::syscall::nt::NtSetInformationThread(
            nk_ntabi::ob::Handle::from_raw((usize::MAX - 1) as *mut c_void),
            10,
            (&raw const ok_slot).cast(),
            4,
        )
    };
    if st_ok_slot != STATUS_SUCCESS {
        return Err("ThreadZeroTlsCell failed on valid slot 0");
    }

    // 7. `ProcessProtectionInformation` (class 61) returns 1-byte `PS_PROTECTION`.
    let mut prot = 0xFFu8;
    let mut prot_len = 0u32;
    // SAFETY: kernel-mode stack outputs.
    let st_prot_short = unsafe {
        crate::syscall::nt::NtQueryInformationProcess(
            nk_ntabi::ob::Handle::CURRENT_PROCESS,
            61,
            (&raw mut prot).cast(),
            0,
            &raw mut prot_len,
        )
    };
    if st_prot_short != STATUS_INFO_LENGTH_MISMATCH {
        return Err(
            "ProcessProtectionInformation(len=0) did not return STATUS_INFO_LENGTH_MISMATCH",
        );
    }
    // SAFETY: kernel-mode stack outputs.
    let st_prot = unsafe {
        crate::syscall::nt::NtQueryInformationProcess(
            nk_ntabi::ob::Handle::CURRENT_PROCESS,
            61,
            (&raw mut prot).cast(),
            1,
            &raw mut prot_len,
        )
    };
    if st_prot != STATUS_SUCCESS || prot != 0 || prot_len != 1 {
        return Err("ProcessProtectionInformation(class 61) returned unexpected result");
    }
    let _ = (KERNEL_MODE, test_proc);
    Ok(())
}

/// Regression test for Commit 7.
fn tm_audit() -> Result<(), &'static str> {
    use crate::object::handle;
    use nk_ntabi::alpc::{
        ALPC_MESSAGE_SID_INFORMATION, ALPC_PORT_ATTRIBUTES, LPC_DATAGRAM, PORT_MESSAGE,
    };
    use nk_ntabi::ob::{OBJ_KERNEL_HANDLE, OBJECT_ATTRIBUTES};
    use nk_ntabi::status::*;

    // 1. `NtAcceptConnectPort` rejects a forged/unreceived MessageId.
    // SAFETY: `PORT_MESSAGE` is plain C data valid when zeroed.
    let mut forged_req: PORT_MESSAGE = unsafe { core::mem::zeroed() };
    forged_req.TotalLength = size_of::<PORT_MESSAGE>() as u16;
    forged_req.MessageId = 0x7FFF_1234;
    let mut srv_h = nk_ntabi::ob::Handle::NULL;
    // SAFETY: kernel-mode stack buffers.
    let st_forge = unsafe {
        crate::syscall::nt::NtAcceptConnectPort(
            &raw mut srv_h,
            core::ptr::null_mut(),
            &raw const forged_req,
            1,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    if st_forge != STATUS_REPLY_MESSAGE_MISMATCH {
        return Err("NtAcceptConnectPort accepted an unreceived MessageId");
    }

    // 2. `ALPC_MESSAGE_SID_INFORMATION` returns actual sender SID
    //    (anonymous S-1-5-7) rather than hardcoded LocalSystem.
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: core::ptr::null_mut(),
        Attributes: OBJ_KERNEL_HANDLE,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let pattr = ALPC_PORT_ATTRIBUTES {
        Flags: 0,
        SecurityQos: nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE {
            Length: size_of::<nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE>() as u32,
            ImpersonationLevel: 2,
            ContextTrackingMode: 0,
            EffectiveOnly: 0,
        },
        MaxMessageLength: 256,
        MemoryBandwidth: 0,
        MaxPoolUsage: 0,
        MaxSectionSize: 0,
        MaxViewSize: 0,
        MaxTotalSectionSize: 0,
        DupObjectTypes: 0,
        Reserved: 0,
    };
    let mut port_h = nk_ntabi::ob::Handle::NULL;
    // SAFETY: stack buffers.
    let st_cp = unsafe {
        crate::syscall::nt::NtAlpcCreatePort(&raw mut port_h, &raw const oa, &raw const pattr)
    };
    if st_cp != STATUS_SUCCESS {
        return Err("NtAlpcCreatePort failed in tm.audit");
    }
    let anon_tok = crate::security::token::create(crate::lib::security::token::Token::anonymous())
        .ok_or("anonymous token create failed in tm.audit")?;
    let cur_thread = crate::kcore::thread::CurrentThread::current().ptr();
    let alpc_sid_res: Result<(), &'static str> = (|| {
        // Impersonate anonymous token so send-time sender snapshot captures S-1-5-7.
        // SAFETY: live thread and token.
        let st_imp = unsafe {
            crate::security::exports::PsImpersonateClient(
                cur_thread.cast(),
                anon_tok.as_ptr(),
                0,
                0,
                2,
            )
        };
        if st_imp != STATUS_SUCCESS {
            return Err("PsImpersonateClient failed in tm.audit");
        }
        // SAFETY: `PORT_MESSAGE` is plain C data valid when zeroed.
        let mut send_msg: PORT_MESSAGE = unsafe { core::mem::zeroed() };
        send_msg.DataLength = 0;
        send_msg.TotalLength = size_of::<PORT_MESSAGE>() as u16;
        send_msg.Type = LPC_DATAGRAM;
        // SAFETY: stack buffer.
        let st_send = unsafe {
            crate::syscall::nt::NtAlpcSendWaitReceivePort(
                port_h,
                0,
                &raw mut send_msg,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null(),
            )
        };
        crate::security::exports::PsRevertToSelf();
        if st_send != STATUS_SUCCESS {
            return Err("NtAlpcSendWaitReceivePort(send) failed in tm.audit");
        }
        // SAFETY: `PORT_MESSAGE` is plain C data valid when zeroed.
        let mut recv_msg: PORT_MESSAGE = unsafe { core::mem::zeroed() };
        let mut recv_len: usize = size_of::<PORT_MESSAGE>();
        let zero_timeout: i64 = 0;
        // SAFETY: stack buffers.
        let st_recv = unsafe {
            crate::syscall::nt::NtAlpcSendWaitReceivePort(
                port_h,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut recv_msg,
                &raw mut recv_len,
                core::ptr::null_mut(),
                &raw const zero_timeout,
            )
        };
        if st_recv != STATUS_SUCCESS {
            return Err("NtAlpcSendWaitReceivePort(recv) failed in tm.audit");
        }
        let mut sid_buf = [0u8; 32];
        let mut ret_len = 0u32;
        // SAFETY: stack buffers.
        let st_sid = unsafe {
            crate::syscall::nt::NtAlpcQueryInformationMessage(
                port_h,
                &raw const recv_msg,
                ALPC_MESSAGE_SID_INFORMATION,
                sid_buf.as_mut_ptr().cast(),
                sid_buf.len() as u32,
                &raw mut ret_len,
            )
        };
        if st_sid != STATUS_SUCCESS {
            return Err("NtAlpcQueryInformationMessage(SID) failed in tm.audit");
        }
        let anon_sid = crate::lib::security::token::ANONYMOUS_LOGON;
        if ret_len as usize != anon_sid.len() || sid_buf[..anon_sid.len()] != anon_sid {
            return Err("ALPC_MESSAGE_SID_INFORMATION did not return sender's actual SID");
        }
        Ok(())
    })();
    crate::security::exports::PsRevertToSelf();
    handle::close(port_h.as_u64());
    alpc_sid_res?;

    // 3. `NtCreateEnlistment` attaches explicit SD (and rejects bogus SD pointer).
    let mut tm_h = nk_ntabi::ob::Handle::NULL;
    let mut rm_h = nk_ntabi::ob::Handle::NULL;
    let mut tx_h = nk_ntabi::ob::Handle::NULL;
    let k_oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: core::ptr::null_mut(),
        Attributes: OBJ_KERNEL_HANDLE,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut rm_guid = crate::transaction::new_guid();
    // SAFETY: stack buffers; create volatile TM + RM + TX.
    let st_tm = unsafe {
        crate::syscall::nt::NtCreateTransactionManager(
            &raw mut tm_h,
            0x001F_003F,
            &raw const k_oa,
            core::ptr::null(),
            1, /* VOLATILE */
            0,
        )
    };
    if st_tm != STATUS_SUCCESS {
        return Err("NtCreateTransactionManager failed in tm.audit");
    }
    // SAFETY: stack buffers.
    let st_rm = unsafe {
        crate::syscall::nt::NtCreateResourceManager(
            &raw mut rm_h,
            0x001F_007F,
            tm_h,
            &raw mut rm_guid,
            &raw const k_oa,
            1, /* VOLATILE */
            core::ptr::null(),
        )
    };
    if st_rm != STATUS_SUCCESS {
        handle::close(tm_h.as_u64());
        return Err("NtCreateResourceManager failed in tm.audit");
    }
    // SAFETY: stack buffers.
    let st_tx = unsafe {
        crate::syscall::nt::NtCreateTransaction(
            &raw mut tx_h,
            0x001F_003F,
            &raw const k_oa,
            core::ptr::null(),
            tm_h,
            0,
            0,
            0,
            core::ptr::null(),
            core::ptr::null(),
        )
    };
    if st_tx != STATUS_SUCCESS {
        handle::close(rm_h.as_u64());
        handle::close(tm_h.as_u64());
        return Err("NtCreateTransaction failed in tm.audit");
    }
    // Pass an invalid self-relative SD header (revision = 99) -> must fail instead of being discarded!
    let mut bad_sd = [0u8; 20];
    bad_sd[0] = 99;
    let bad_en_oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: core::ptr::null_mut(),
        Attributes: OBJ_KERNEL_HANDLE,
        SecurityDescriptor: bad_sd.as_mut_ptr().cast(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut en_h = nk_ntabi::ob::Handle::NULL;
    // SAFETY: stack buffers.
    let st_bad_en = unsafe {
        crate::syscall::nt::NtCreateEnlistment(
            &raw mut en_h,
            0x001F_001F,
            rm_h,
            tx_h,
            &raw const bad_en_oa,
            0,
            0x0000_000E,
            core::ptr::null_mut(),
        )
    };
    handle::close(tx_h.as_u64());
    handle::close(rm_h.as_u64());
    handle::close(tm_h.as_u64());
    if st_bad_en == STATUS_SUCCESS {
        handle::close(en_h.as_u64());
        return Err("NtCreateEnlistment silently discarded invalid SecurityDescriptor");
    }
    Ok(())
}

/// Audit verification for Commit 8:
/// 1. `mm::io` tracks >256 simultaneous MMIO mappings via its overflow list
///    and drops the emptied overflow buffer on unmap with zero pool leak.
/// 2. `PutDmaAdapter` discards queued channel waiters without invoking their
///    callbacks on a dying adapter, and monotonic channel `lease_id` prevents
///    a callback that already called `FreeAdapterChannel` from clobbering a
///    subsequent waiter's `KEEP_OBJECT` registers.
fn hal_audit() -> Result<(), &'static str> {
    use crate::hal::dma;
    use crate::lib::hal::dma::Description;
    use crate::memory::{self, io as mm_io, pool};
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, Ordering};
    use nk_ntabi::dma::DMA_ADAPTER;
    use nk_ntabi::io::{DEVICE_OBJECT, IRP};
    use nk_ntabi::status::STATUS_SUCCESS;

    const KEEP_OBJECT: u32 = 1;

    struct TestIoMap(*mut u8, usize);
    impl TestIoMap {
        fn new(
            pa: memory::Pa,
            bytes: usize,
            prot: crate::lib::memory::protect::Protection,
        ) -> Option<Self> {
            mm_io::map_physical(pa, bytes, prot).map(|va| Self(va, bytes))
        }
    }
    impl Drop for TestIoMap {
        fn drop(&mut self) {
            // SAFETY: `self.0` came from `map_physical` for `self.1` bytes.
            unsafe { mm_io::unmap_physical(self.0, self.1) };
        }
    }

    // 1. >256 simultaneous `mm::io::map_physical` mappings.
    let base_blocks = pool::usage_excluding_workers().blocks;
    let Some(frame) = memory::OwnedFrame::alloc() else {
        return Err("hal.audit: failed to allocate test frame");
    };
    let frame_pa = frame.pa();
    let Some(prot) =
        crate::lib::memory::protect::protection(crate::lib::memory::protect::PAGE_READWRITE)
    else {
        return Err("hal.audit: protection lookup failed");
    };
    let mut maps: alloc::vec::Vec<TestIoMap> = alloc::vec::Vec::new();
    let target_maps = 260usize;
    for _ in 0..target_maps {
        let Some(m) = TestIoMap::new(frame_pa, 4096, prot) else {
            return Err("hal.audit: map_physical failed during >256 test");
        };
        maps.push(m);
    }
    // Unmap the first 256; entries 257..260 must still keep the PA active.
    maps.drain(..256);
    let active_after_256 = mm_io::is_io_space_active(frame_pa, frame_pa.saturating_add(4096));
    drop(maps);
    let active_after_all = mm_io::is_io_space_active(frame_pa, frame_pa.saturating_add(4096));
    drop(frame);
    if !active_after_256 {
        return Err("hal.audit: >256th IO mapping was silently dropped");
    }
    if active_after_all {
        return Err("hal.audit: IO range remained active after all unmaps");
    }
    if pool::usage_excluding_workers().blocks != base_blocks {
        return Err("hal.audit: IO_RANGES overflow leaked pool blocks");
    }

    // 1b. Non-WB `map_physical` on RAM updates the direct-map cache attribute
    // (splitting huge direct-map pages on demand), rejects conflicting UC vs WC
    // overrides on the same frame, and restores WB once the last mapping leaves.
    {
        let base_blocks = pool::usage_excluding_workers().blocks;
        let Some(ram_frame) = memory::OwnedFrame::alloc() else {
            return Err("hal.audit: failed to allocate RAM frame for cache override test");
        };
        let ram_pa = ram_frame.pa();
        let uc_prot = crate::lib::memory::protect::protection(
            crate::lib::memory::protect::PAGE_READWRITE | crate::lib::memory::protect::PAGE_NOCACHE,
        )
        .ok_or("hal.audit: UC protection lookup failed")?;
        let wc_prot = crate::lib::memory::protect::protection(
            crate::lib::memory::protect::PAGE_READWRITE
                | crate::lib::memory::protect::PAGE_WRITECOMBINE,
        )
        .ok_or("hal.audit: WC protection lookup failed")?;
        if memory::map::direct_cache(ram_pa) != Some(crate::lib::memory::pt::Cache::Cached) {
            return Err("hal.audit: direct map of fresh RAM frame was not Cached");
        }
        {
            let m1 = TestIoMap::new(ram_pa, 4096, uc_prot)
                .ok_or("hal.audit: UC map_physical on RAM failed")?;
            if memory::map::direct_cache(ram_pa) != Some(crate::lib::memory::pt::Cache::Uncached) {
                return Err("hal.audit: direct map was not updated to Uncached");
            }
            if TestIoMap::new(ram_pa, 4096, wc_prot).is_some() {
                return Err("hal.audit: conflicting WC override over UC RAM frame was accepted");
            }
            let m2 = TestIoMap::new(ram_pa, 4096, uc_prot)
                .ok_or("hal.audit: second matching UC map_physical failed")?;
            drop(m1);
            if memory::map::direct_cache(ram_pa) != Some(crate::lib::memory::pt::Cache::Uncached) {
                return Err("hal.audit: direct map reverted to WB while second UC alias remained");
            }
            drop(m2);
        }
        if memory::map::direct_cache(ram_pa) != Some(crate::lib::memory::pt::Cache::Cached) {
            return Err("hal.audit: direct map was not restored to Cached after UC unmap");
        }
        {
            let m_wc = TestIoMap::new(ram_pa, 4096, wc_prot)
                .ok_or("hal.audit: WC map_physical on RAM failed")?;
            if memory::map::direct_cache(ram_pa)
                != Some(crate::lib::memory::pt::Cache::WriteCombine)
            {
                return Err("hal.audit: direct map was not updated to WriteCombine");
            }
            drop(m_wc);
        }
        if memory::map::direct_cache(ram_pa) != Some(crate::lib::memory::pt::Cache::Cached) {
            return Err("hal.audit: direct map was not restored to Cached after WC unmap");
        }
        drop(ram_frame);
        if pool::usage_excluding_workers().blocks != base_blocks {
            return Err("hal.audit: cache override table leaked pool blocks");
        }
    }

    // 2. PutDmaAdapter must not run queued waiters on a dying adapter.
    let desc = Description {
        version: 3,
        master: true,
        scatter_gather: true,
        dma32: true,
        dma64: true,
        maximum_length: 0x1_0000,
        address_width: 64,
    };
    let Some((adapter, _regs)) = dma::get_adapter(&desc) else {
        return Err("hal.audit: get_adapter failed");
    };
    extern "C" fn keep_cb(
        _dev: *mut DEVICE_OBJECT,
        _irp: *mut IRP,
        _base: *mut c_void,
        _ctx: *mut c_void,
    ) -> u32 {
        KEEP_OBJECT
    }
    extern "C" fn mark_cb(
        _dev: *mut DEVICE_OBJECT,
        _irp: *mut IRP,
        _base: *mut c_void,
        ctx: *mut c_void,
    ) -> u32 {
        // SAFETY: `ctx` points to a stack `AtomicBool` live across the call.
        unsafe { (*ctx.cast::<AtomicBool>()).store(true, Ordering::Release) };
        KEEP_OBJECT
    }
    let w2_ran = AtomicBool::new(false);
    // SAFETY: `adapter` came from `get_adapter` and its `DmaOperations` table
    // holds valid NK function pointers.
    unsafe {
        let ops = (*adapter).DmaOperations;
        let alloc_ch: unsafe extern "C" fn(
            *mut DMA_ADAPTER,
            *mut DEVICE_OBJECT,
            u32,
            Option<extern "C" fn(*mut DEVICE_OBJECT, *mut IRP, *mut c_void, *mut c_void) -> u32>,
            *mut c_void,
        ) -> i32 = core::mem::transmute((*ops).AllocateAdapterChannel);
        let put_adapter: unsafe extern "C" fn(*mut DMA_ADAPTER) =
            core::mem::transmute((*ops).PutDmaAdapter);
        let st1 = alloc_ch(
            adapter,
            core::ptr::null_mut(),
            1,
            Some(keep_cb),
            core::ptr::null_mut(),
        );
        let st2 = alloc_ch(
            adapter,
            core::ptr::null_mut(),
            1,
            Some(mark_cb),
            (&raw const w2_ran).cast_mut().cast(),
        );
        put_adapter(adapter);
        if st1 != STATUS_SUCCESS || st2 != STATUS_SUCCESS {
            return Err("hal.audit: AllocateAdapterChannel failed");
        }
    }
    if w2_ran.load(Ordering::Acquire) {
        return Err("hal.audit: PutDmaAdapter invoked queued waiter on dying adapter");
    }

    // 3. Channel lease_id prevents stale KEEP_OBJECT from clobbering
    //    a newer waiter's kept registers.
    struct LeaseCtx {
        adapter: *mut DMA_ADAPTER,
        alloc_ch: unsafe extern "C" fn(
            *mut DMA_ADAPTER,
            *mut DEVICE_OBJECT,
            u32,
            Option<extern "C" fn(*mut DEVICE_OBJECT, *mut IRP, *mut c_void, *mut c_void) -> u32>,
            *mut c_void,
        ) -> i32,
        free_ch: unsafe extern "C" fn(*mut DMA_ADAPTER),
        w2_ran: AtomicBool,
    }
    extern "C" fn reentrant_cb(
        _dev: *mut DEVICE_OBJECT,
        _irp: *mut IRP,
        _base: *mut c_void,
        ctx: *mut c_void,
    ) -> u32 {
        // SAFETY: `ctx` points to `LeaseCtx` on our stack.
        let c = unsafe { &*ctx.cast::<LeaseCtx>() };
        // Queue waiter 2, then release our own channel so waiter 2 runs and
        // keeps the channel with a newer lease, then return KEEP_OBJECT.
        // SAFETY: valid adapter and function pointers.
        unsafe {
            let _ = (c.alloc_ch)(
                c.adapter,
                core::ptr::null_mut(),
                1,
                Some(mark_cb),
                (&raw const c.w2_ran).cast_mut().cast(),
            );
            (c.free_ch)(c.adapter);
        }
        KEEP_OBJECT
    }
    let dma_blocks = pool::usage_excluding_workers().blocks;
    let Some((adapter2, _)) = dma::get_adapter(&desc) else {
        return Err("hal.audit: second get_adapter failed");
    };
    // SAFETY: `adapter2` came from `get_adapter`.
    let w2_lease_ran = unsafe {
        let ops = (*adapter2).DmaOperations;
        let alloc_ch: unsafe extern "C" fn(
            *mut DMA_ADAPTER,
            *mut DEVICE_OBJECT,
            u32,
            Option<extern "C" fn(*mut DEVICE_OBJECT, *mut IRP, *mut c_void, *mut c_void) -> u32>,
            *mut c_void,
        ) -> i32 = core::mem::transmute((*ops).AllocateAdapterChannel);
        let free_ch: unsafe extern "C" fn(*mut DMA_ADAPTER) =
            core::mem::transmute((*ops).FreeAdapterChannel);
        let put_adapter: unsafe extern "C" fn(*mut DMA_ADAPTER) =
            core::mem::transmute((*ops).PutDmaAdapter);
        let ctx = LeaseCtx {
            adapter: adapter2,
            alloc_ch,
            free_ch,
            w2_ran: AtomicBool::new(false),
        };
        let st = alloc_ch(
            adapter2,
            core::ptr::null_mut(),
            1,
            Some(reentrant_cb),
            (&raw const ctx).cast_mut().cast(),
        );
        free_ch(adapter2);
        put_adapter(adapter2);
        st == STATUS_SUCCESS && ctx.w2_ran.load(Ordering::Acquire)
    };
    if !w2_lease_ran {
        return Err("hal.audit: re-entrant FreeAdapterChannel did not advance waiter");
    }
    if pool::usage_excluding_workers().blocks != dma_blocks {
        return Err("hal.audit: stale KEEP_OBJECT leaked map registers");
    }

    // Audit Finding 8: on x86-64 SMP, every online CPU (BSP and all APs) must
    // have identical control-register policy including `CR4.MCE` (bit 6) and
    // `CR4.DE` (bit 3).
    #[cfg(target_arch = "x86_64")]
    {
        use crate::kcore::{ipi, pcr, smp};
        use core::sync::atomic::AtomicU64;

        const CR4_DE: u64 = 1 << 3;
        const CR4_MCE: u64 = 1 << 6;
        const CR4_PGE: u64 = 1 << 7;
        const CR4_OSFXSR: u64 = 1 << 9;
        const CR4_OSXMMEXCPT: u64 = 1 << 10;
        const CR4_OSXSAVE: u64 = 1 << 18;
        const CR4_SMEP: u64 = 1 << 20;
        const CR4_SMAP: u64 = 1 << 21;
        const POLICY_MASK: u64 = CR4_DE
            | CR4_MCE
            | CR4_PGE
            | CR4_OSFXSR
            | CR4_OSXMMEXCPT
            | CR4_OSXSAVE
            | CR4_SMEP
            | CR4_SMAP;

        struct Cr4Snap {
            vals: [AtomicU64; 64],
        }
        fn capture_cr4(snap: &Cr4Snap) {
            let cpu = pcr::current_processor() as usize;
            let cr4: u64;
            // SAFETY: reading `CR4` at Ring 0 has no side effects.
            unsafe {
                core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            }
            if cpu < snap.vals.len() {
                snap.vals[cpu].store(cr4, Ordering::Release);
            }
        }
        let snap = Cr4Snap {
            vals: [const { AtomicU64::new(0) }; 64],
        };
        ipi::call_ref(smp::online_set(), &snap, capture_cr4);
        let bsp = snap.vals[0].load(Ordering::Acquire) & POLICY_MASK;
        if (bsp & CR4_MCE) == 0 {
            return Err("hal.audit: BSP missing CR4.MCE");
        }
        if (bsp & CR4_DE) == 0 {
            return Err("hal.audit: BSP missing CR4.DE");
        }
        for cpu in smp::online_set().iter() {
            if cpu >= snap.vals.len() {
                continue;
            }
            let got = snap.vals[cpu].load(Ordering::Acquire) & POLICY_MASK;
            if (got & CR4_MCE) == 0 {
                return Err("hal.audit: AP missing CR4.MCE");
            }
            if got != bsp {
                return Err("hal.audit: AP CR4 policy differs from BSP");
            }
        }
    }

    Ok(())
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
