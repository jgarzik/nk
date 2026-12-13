//! What a driver asks about a request and its requestor: the I/O
//! priority, the requestor's process, the stack it runs on; and what
//! it notes on the requestor's thread.

#![allow(non_snake_case)]

#[cfg(feature = "selftest")]
use super::irp;
pub(super) use super::irp::DrvIrp;
pub(super) use core::ffi::c_void;
pub(super) use nk_ntabi::io::*;
pub(super) use nk_ntabi::status::*;
#[cfg(feature = "selftest")]
use nk_ntabi::thread::DEVICE_TO_VERIFY;
pub(super) use nk_ntabi::thread::{IO_BOOST_COUNT, IO_QOS_BOOST_COUNT};

/// [`IoGetIoPriorityHint`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiopriorityhint):
/// the request's I/O priority, read out of the IRP's flags as the
/// Compute the I/O priority hint of `view`.
pub(super) fn io_priority_hint_of(view: &DrvIrp<'_>) -> u32 {
    let thread = view.thread().cast::<u8>();
    let boosted = !thread.is_null() && {
        let boost_slot = thread.wrapping_add(IO_BOOST_COUNT).cast::<u32>();
        // SAFETY: `view` guarantees any non-null `Thread` is a live `ETHREAD`.
        unsafe { boost_slot.read() != 0 }
    };
    io_priority_hint(view.flags(), boosted)
}

/// Compute `[base_prio, page, io]` priority info for `(view, file_has_ext, thread)`.
pub(super) fn retrieve_priority_info(
    view: Option<&DrvIrp<'_>>,
    file_has_ext: impl FnOnce() -> bool,
    thread: Option<&crate::kcore::thread::Thread>,
) -> [u32; 3] {
    use nk_ntabi::thread::{
        BASE_PRIORITY, CROSS_THREAD_FLAGS, PRIORITY, PROCESS, SCHEDULING_GROUP,
        THREAD_IO_PRIORITY_SHIFT, THREAD_PAGE_PRIORITY_SHIFT,
    };
    /// `IRP_IO_PRIORITY_MASK` in an IRP's flags.
    const IRP_PRIORITY: u32 = 0xE_0000;
    const NORMAL: u32 = 2;
    let thread_raw = thread.map_or(core::ptr::null::<u8>(), |t| {
        core::ptr::from_ref(t).cast::<u8>()
    });
    let background = || {
        let proc_slot = thread_raw
            .wrapping_add(PROCESS)
            .cast::<*const crate::process::process::Process>();
        // SAFETY: `thread_raw` points to a live `SafeBody` `Thread`.
        let process = unsafe { proc_slot.read() };
        // SAFETY: `process` is `thread`'s owning `SafeBody` `Process`, live for the call.
        unsafe { &*process }.is_background()
    };
    let flags = || {
        let flags_slot = thread_raw.wrapping_add(CROSS_THREAD_FLAGS).cast::<u32>();
        // SAFETY: `thread_raw` points to a live `SafeBody` `Thread`.
        unsafe { flags_slot.read() }
    };
    let io = if let Some(view) = view
        && view.flags() & IRP_PRIORITY != 0
    {
        io_priority_hint_of(view)
    } else if file_has_ext() {
        crate::debug::bugcheck(format_args!(
            "IoRetrievePriorityInfo: NK does not implement a file object's own priority"
        ));
    } else if thread_raw.is_null() {
        NORMAL
    } else {
        let mut io = if background() {
            0
        } else {
            flags() >> THREAD_IO_PRIORITY_SHIFT & 7
        };
        if io < NORMAL && thread_raw.addr() == crate::kcore::thread::current_id() {
            let boost_slot = thread_raw.wrapping_add(IO_BOOST_COUNT).cast::<u32>();
            // SAFETY: `thread_raw` is the live current `Thread`.
            let boost = unsafe { boost_slot.read() };
            if boost != 0 {
                io = NORMAL;
            }
        }
        io
    };
    if thread_raw.is_null() {
        return [u32::MAX, u32::MAX, NORMAL];
    }
    let prio_slot = thread_raw.wrapping_add(PRIORITY).cast::<i8>();
    // SAFETY: `thread_raw` points to a live `SafeBody` `Thread`.
    let prio = unsafe { prio_slot.read() };
    if prio < 16 {
        let sg_slot = thread_raw
            .wrapping_add(SCHEDULING_GROUP)
            .cast::<*const u8>();
        // SAFETY: `thread_raw` points to a live `SafeBody` `Thread`.
        let sg = unsafe { sg_slot.read() };
        if !sg.is_null() {
            crate::debug::bugcheck(format_args!(
                "IoRetrievePriorityInfo: NK does not implement threads in scheduling groups"
            ));
        }
    }
    let base_slot = thread_raw.wrapping_add(BASE_PRIORITY).cast::<i8>();
    // SAFETY: `thread_raw` points to a live `SafeBody` `Thread`.
    let base_prio = i32::from(unsafe { base_slot.read() }).cast_unsigned();
    let mut page = flags() >> THREAD_PAGE_PRIORITY_SHIFT & 7;
    if background() {
        page = page.min(NORMAL);
    }
    [base_prio, page, io]
}

/// Bounds `(low, high)` of the current kernel stack, or `(0, 0)` if unknown.
pub(super) fn current_stack_limits() -> (usize, usize) {
    let here = 0u8;
    crate::kcore::unwind::stack_holding((&raw const here).addr() as u64).map_or((0, 0), |stack| {
        (
            crate::rt::usize_from_u64(stack.base),
            crate::rt::usize_from_u64(stack.top),
        )
    })
}

/// Record an I/O priority hint (`0..5`) in `thread`'s `CrossThreadFlags`.
pub(super) fn set_thread_io_priority_hint(
    thread: &crate::kcore::thread::Thread,
    hint: u32,
) -> NTSTATUS {
    use core::sync::atomic::{AtomicU32, Ordering};
    use nk_ntabi::thread::{CROSS_THREAD_FLAGS, THREAD_IO_PRIORITY_SHIFT};
    if hint >= 5 {
        return STATUS_INVALID_PARAMETER;
    }
    let raw = core::ptr::from_ref(thread).cast::<u8>().cast_mut();
    let slot = raw.wrapping_add(CROSS_THREAD_FLAGS).cast::<u32>();
    let mask = !(7u32 << THREAD_IO_PRIORITY_SHIFT);
    // SAFETY: `thread` is a live `SafeBody` `Thread`; `CrossThreadFlags` is a
    // 4-byte aligned `u32` updated atomically alongside `se::impersonate`.
    let flags = unsafe { AtomicU32::from_ptr(slot) };
    flags
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            Some((cur & mask) | (hint << THREAD_IO_PRIORITY_SHIFT))
        })
        .ok();
    STATUS_SUCCESS
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// What drivers ask about a request, of IRPs the test makes: the
    /// priority in the flags, the requestor's process id, the stack, the
    /// device to verify. Returns the answers checked.
    pub(crate) fn test() -> Result<u32, &'static str> {
        use crate::kcore::thread;
        let request = irp::alloc(1);
        if request.is_null() {
            return Err("no memory for an IRP");
        }
        let me = thread::CurrentThread::current().ptr().cast::<u8>();
        let mut device = 0u64;
        let device = (&raw mut device).cast::<DEVICE_OBJECT>();
        let verdict = (|| {
            let noted = || {
                let slot = me
                    .wrapping_add(DEVICE_TO_VERIFY)
                    .cast::<*mut DEVICE_OBJECT>();
                // SAFETY: `me` is the live current `ETHREAD`.
                unsafe { slot.read() }
            };
            // An IRP no thread made.
            // SAFETY: `request` is the test's live IRP.
            let prio_none = unsafe { crate::io::exports::IoGetIoPriorityHint(request) };
            // SAFETY: `request` is the test's live IRP.
            let paging_none = unsafe { crate::io::exports::IoGetPagingIoPriority(request) };
            // SAFETY: `request` is the test's live IRP.
            let pid_none = unsafe { crate::io::exports::IoGetRequestorProcessId(request) };
            if prio_none != IO_PRIORITY_NORMAL
                || paging_none != IO_PAGING_PRIORITY_INVALID
                || pid_none != 0
                || crate::io::exports::IoIs32bitProcess(request) != 0
                || crate::io::exports::IoIs32bitProcess(core::ptr::null_mut()) != 0
            {
                return Err("an IRP no thread made was not answered for as one");
            }
            let before = noted();
            // SAFETY: `request` is the test's live IRP and `device` is a local test pointer.
            unsafe { crate::io::exports::IoSetHardErrorOrVerifyDevice(request, device) };
            if noted() != before {
                return Err("a device to verify was noted on a thread for an IRP of no thread");
            }
            // The running thread's request, with a low priority hint.
            // SAFETY: `request` is the test's live IRP.
            let req_view = unsafe { DrvIrp::from_driver(request) };
            req_view.bind_current_thread();
            req_view.set_flags(2 << 17);
            let sys_proc = crate::process::process::system();
            // SAFETY: `system()` returns the permanent `SafeBody` System `Process`.
            let system = unsafe { &*sys_proc }.pid();
            // SAFETY: `request` is the test's live IRP bound to the current thread.
            let prio_low = unsafe { crate::io::exports::IoGetIoPriorityHint(request) };
            // SAFETY: `request` is the test's live IRP bound to the current thread.
            let pid_sys = unsafe { crate::io::exports::IoGetRequestorProcessId(request) };
            if prio_low != IO_PRIORITY_LOW || u64::from(pid_sys) != system || system == 0 {
                return Err("a thread's request does not say its priority and its process");
            }
            req_view.set_flags(IRP_PAGING_IO | 5 << 17);
            // SAFETY: `request` is the test's live IRP.
            let paging_high = unsafe { crate::io::exports::IoGetPagingIoPriority(request) };
            // SAFETY: `request` is the test's live IRP.
            let prio_high = unsafe { crate::io::exports::IoGetIoPriorityHint(request) };
            if paging_high != IO_PAGING_PRIORITY_HIGH || prio_high != 4 {
                return Err("a paging request does not say its priority");
            }
            // SAFETY: `request` is the test's live IRP bound to the current thread.
            unsafe { crate::io::exports::IoSetHardErrorOrVerifyDevice(request, device) };
            let after = noted();
            // SAFETY: restore `DeviceToVerify` on the current thread.
            unsafe { crate::io::exports::IoSetHardErrorOrVerifyDevice(request, before) };
            if after != device || noted() != before {
                return Err("the device to verify was not noted on the request's thread");
            }
            // The stack this runs on holds a local, and is the thread's.
            let (mut low, mut high) = (1usize, 1usize);
            // SAFETY: `low` and `high` are local writable `usize` variables.
            unsafe { crate::io::exports::IoGetStackLimits(&raw mut low, &raw mut high) };
            let here = (&raw const low).addr();
            let stack = thread::current_stack();
            if !(low <= here && here < high) || (low as u64, high as u64) != (stack.base, stack.top)
            {
                return Err("the stack limits are not those of the stack the caller is on");
            }
            // Attribution: nothing is attributed, so no handle is one.
            let (version_one, version_two) = (1u32, 2u32);
            let mut handle = core::ptr::null_mut();
            // SAFETY: `version_two` is a readable local `u32`.
            let attr_v2 = unsafe {
                crate::io::exports::IoRecordIoAttribution(handle, &raw const version_two)
            };
            // SAFETY: `version_one` is a readable local `u32`.
            let attr_v1 = unsafe {
                crate::io::exports::IoRecordIoAttribution(handle, &raw const version_one)
            };
            // SAFETY: `request` is the test's live IRP and `handle` is writable.
            let attr_get =
                unsafe { crate::io::exports::IoGetIoAttributionHandle(request, &raw mut handle) };
            if attr_v2 != STATUS_REVISION_MISMATCH
                || attr_v1 != STATUS_INVALID_HANDLE
                || attr_get != STATUS_NOT_FOUND
            {
                return Err("I/O attribution was not answered as on a system that has none");
            }
            // IoValidateDeviceIoControlAccess: checks major function, mode and
            // per-request SL_READ_ACCESS_GRANTED / SL_WRITE_ACCESS_GRANTED flags
            // (not FileObject->ReadAccess/WriteAccess, which belong to share access).
            #[expect(
                clippy::disallowed_methods,
                reason = "selftest initializes stack C ABI FILE_OBJECT"
            )]
            // SAFETY: `FILE_OBJECT` is a C ABI struct valid when zero-initialized for this test.
            let mut fake_file = unsafe { core::mem::zeroed::<FILE_OBJECT>() };
            let fake_file_ptr = &raw mut fake_file;
            let loc = req_view
                .step_to_next_location()
                .ok_or("test IRP had no stack location")?;
            loc.set_major_function(IRP_MJ_READ);
            // SAFETY: `fake_file_ptr` lives until the end of this closure.
            unsafe { loc.set_file_raw(fake_file_ptr) };
            loc.set_flags(0);
            // SAFETY: `request` is the test's live IRP with a valid current stack location.
            if unsafe { crate::io::exports::IoValidateDeviceIoControlAccess(request, 1) }
                != STATUS_INVALID_PARAMETER
            {
                return Err("IoValidateDeviceIoControlAccess accepted a non-control IRP");
            }
            loc.set_major_function(IRP_MJ_DEVICE_CONTROL);
            req_view.set_requestor_mode(crate::syscall::capture::PreviousMode::Kernel);
            // SAFETY: `request` is the test's live IRP with a valid current stack location.
            if unsafe { crate::io::exports::IoValidateDeviceIoControlAccess(request, 3) }
                != STATUS_SUCCESS
            {
                return Err("IoValidateDeviceIoControlAccess refused a kernel-mode request");
            }
            req_view.set_requestor_mode(crate::syscall::capture::PreviousMode::User);
            // Setting FileObject.ReadAccess alone must not satisfy user-mode IOCTL access.
            let read_access_slot = fake_file_ptr
                .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, ReadAccess))
                .cast::<u8>();
            // SAFETY: `fake_file` is owned on the local stack.
            unsafe { read_access_slot.write(1) };
            // SAFETY: `request` is the test's live IRP.
            let acc_r = unsafe { crate::io::exports::IoValidateDeviceIoControlAccess(request, 1) };
            // SAFETY: `request` is the test's live IRP.
            let acc_w = unsafe { crate::io::exports::IoValidateDeviceIoControlAccess(request, 2) };
            // SAFETY: `request` is the test's live IRP.
            let acc_bad =
                unsafe { crate::io::exports::IoValidateDeviceIoControlAccess(request, 4) };
            if acc_r != STATUS_ACCESS_DENIED
                || acc_w != STATUS_ACCESS_DENIED
                || acc_bad != STATUS_INVALID_PARAMETER
            {
                return Err("IoValidateDeviceIoControlAccess missed a denied or invalid access");
            }
            loc.set_flags(SL_READ_ACCESS_GRANTED);
            // SAFETY: `request` is the test's live IRP.
            let gr_r = unsafe { crate::io::exports::IoValidateDeviceIoControlAccess(request, 1) };
            // SAFETY: `request` is the test's live IRP.
            let gr_w = unsafe { crate::io::exports::IoValidateDeviceIoControlAccess(request, 2) };
            if gr_r != STATUS_SUCCESS || gr_w != STATUS_ACCESS_DENIED {
                return Err("IoValidateDeviceIoControlAccess mischecked SL_READ_ACCESS_GRANTED");
            }
            loc.set_flags(SL_READ_ACCESS_GRANTED | SL_WRITE_ACCESS_GRANTED);
            // SAFETY: `request` is the test's live IRP.
            if unsafe { crate::io::exports::IoValidateDeviceIoControlAccess(request, 3) }
                != STATUS_SUCCESS
            {
                return Err("IoValidateDeviceIoControlAccess mischecked read+write granted flags");
            }
            // Buffered UserMode completion must still use fault-protected
            // copy even if a filter driver overwrites IRP.RequestorMode to
            // KernelMode before completion.
            let t_irp = irp::alloc(1);
            if t_irp.is_null() {
                return Err("irp::alloc(1) failed for RequestorMode tamper test");
            }
            // SAFETY: `t_irp` was freshly allocated by `irp::alloc(1)`.
            let t_view = unsafe { DrvIrp::from_driver(t_irp) };
            let mut sys_buf = [0x5Au8; 8];
            let mut iosb = nk_ntabi::io::IO_STATUS_BLOCK {
                Status: STATUS_PENDING,
                Information: 0,
            };
            // SAFETY: `t_irp` is owned by this test.
            unsafe { irp::requestor_keeps(t_irp) };
            // SAFETY: `t_irp` is owned by this test.
            unsafe { irp::set_requestor_room(t_irp, sys_buf.len()) };
            t_view.set_requestor_mode(crate::syscall::capture::PreviousMode::User);
            t_view.set_flags(nk_ntabi::io::IRP_BUFFERED_IO | nk_ntabi::io::IRP_INPUT_OPERATION);
            // SAFETY: `sys_buf` lives across `irp::complete(t_irp, 0)` below.
            unsafe { t_view.set_system_buffer(sys_buf.as_mut_ptr().cast()) };
            // SAFETY: unmapped user address intentionally tested for fault-protected copy-out.
            unsafe { t_view.set_user_buffer(core::ptr::with_exposed_provenance_mut(0x1_0000)) };
            // SAFETY: `iosb` lives across `irp::complete(t_irp, 0)` below.
            unsafe { t_view.set_user_iosb(&raw mut iosb) };
            t_view.bind_current_thread();
            // SAFETY: `t_irp` is owned by this test.
            unsafe { irp::enroll_sync_irp(t_irp, 0, true) };
            t_view.set_status(STATUS_SUCCESS);
            t_view.set_information(sys_buf.len());
            // Simulate a filter driver setting RequestorMode to KernelMode:
            // per WDM ABI, `IoValidateDeviceIoControlAccess` honors the
            // driver-writable `IRP.RequestorMode` field, while NK's private
            // completion metadata still fault-protects buffered copy-out.
            t_view.set_requestor_mode(crate::syscall::capture::PreviousMode::Kernel);
            let t_loc = t_view
                .step_to_next_location()
                .ok_or("tamper test IRP had no stack location")?;
            t_loc.set_major_function(IRP_MJ_DEVICE_CONTROL);
            t_loc.set_flags(0);
            // SAFETY: `t_irp` is live with a valid current stack location.
            let t_acc = unsafe { crate::io::exports::IoValidateDeviceIoControlAccess(t_irp, 1) };
            if t_acc != STATUS_SUCCESS {
                // SAFETY: `t_irp` is uniquely owned by this test.
                unsafe { irp::free(t_irp) };
                return Err("IoValidateDeviceIoControlAccess ignored driver-set KernelMode");
            }
            // SAFETY: `t_irp` is owned by this test with `requestor_keeps` set.
            unsafe { irp::complete(t_irp, 0) };
            // SAFETY: completion finished and `requestor_keeps` left `t_irp` for us to free.
            unsafe { irp::free(t_irp) };
            if iosb.Status != STATUS_ACCESS_VIOLATION {
                return Err("buffered completion did not fault-protect after RequestorMode tamper");
            }
            Ok(23)
        })();
        // SAFETY: `request` is the test's own live IRP.
        unsafe { DrvIrp::from_driver(request) }.clear_thread();
        // SAFETY: `request` is uniquely owned by this test and no driver holds it.
        unsafe { irp::free(request) };
        verdict
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;

/// `IoIsIoPriorityBoostActive` (not exported; slot 3 of the I/O rate
/// control host's interface, which `iorate.sys` calls): nonzero while
/// `thread` holds an I/O quality-of-service boost, read from
/// `ETHREAD.IoQoSBoostCount` as the pinned kernel reads it.
///
/// # Safety
/// `thread` is a live thread.
pub(crate) unsafe extern "C" fn IoIsIoPriorityBoostActive(thread: *const c_void) -> u8 {
    let slot = thread
        .cast::<u8>()
        .wrapping_add(IO_QOS_BOOST_COUNT)
        .cast::<u32>();
    // SAFETY: per the contract, `thread` is a live `ETHREAD`.
    u8::from(unsafe { slot.read() } != 0)
}
