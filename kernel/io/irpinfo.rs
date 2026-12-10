//! What a driver asks about a request and its requestor: the I/O
//! priority, the requestor's process, the stack it runs on; and what
//! it notes on the requestor's thread.

#![allow(non_snake_case)]

use super::irp::{self, DrvIrp};
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;
use nk_ntabi::thread::{DEVICE_TO_VERIFY, IO_BOOST_COUNT, IO_QOS_BOOST_COUNT};

/// [`IoGetIoPriorityHint`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiopriorityhint):
/// the request's I/O priority, read out of the IRP's flags as the
/// Compute the I/O priority hint of `view`.
fn io_priority_hint_of(view: &DrvIrp<'_>) -> u32 {
    let thread = view.thread().cast::<u8>();
    let boosted = !thread.is_null() && {
        let boost_slot = thread.wrapping_add(IO_BOOST_COUNT).cast::<u32>();
        // SAFETY: `view` guarantees any non-null `Thread` is a live `ETHREAD`.
        unsafe { boost_slot.read() != 0 }
    };
    io_priority_hint(view.flags(), boosted)
}

/// [`IoGetIoPriorityHint`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiopriorityhint):
/// the I/O priority hint carried by `irp` or its owning thread.
///
/// # Safety
/// `irp` is a live IRP whose thread, if it names one, is a live
/// thread.
pub(crate) unsafe extern "C" fn IoGetIoPriorityHint(irp: *mut IRP) -> u32 {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    io_priority_hint_of(&view)
}

/// [`IoGetPagingIoPriority`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetpagingiopriority):
/// the priority of a paging request, read out of the IRP's flags as
/// the pinned kernel reads it; invalid for a request that is not
/// paging I/O, which is every request while NK pages nothing.
///
/// # Safety
/// `irp` is a live IRP.
pub(crate) unsafe extern "C" fn IoGetPagingIoPriority(irp: *mut IRP) -> u32 {
    // SAFETY: per the contract.
    paging_io_priority(unsafe { DrvIrp::from_driver(irp) }.flags())
}

/// Compute `[base_prio, page, io]` priority info for `(view, file_has_ext, thread)`.
fn retrieve_priority_info(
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

/// [`IoRetrievePriorityInfo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioretrievepriorityinfo):
/// the priorities a file system should give a request.
///
/// # Safety
/// `irp` and `file` are null or live; `thread` is null or a thread
/// object; `info` is a writable `IO_PRIORITY_INFO`.
pub(crate) unsafe extern "C" fn IoRetrievePriorityInfo(
    irp: *mut IRP,
    file: *mut FILE_OBJECT,
    thread: *mut crate::kcore::thread::Thread,
    info: *mut u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::try_from_driver(irp) };
    let file_has_ext = || {
        if file.is_null() {
            return false;
        }
        let ext_slot = file
            .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, FileObjectExtension))
            .cast::<*mut c_void>();
        // SAFETY: caller guarantees non-null `file` is a live `FILE_OBJECT`.
        !unsafe { ext_slot.read() }.is_null()
    };
    // SAFETY: per the contract.
    let thread_ref = (!thread.is_null()).then(|| unsafe { &*thread });
    let [base_prio, page, io] = retrieve_priority_info(view.as_ref(), file_has_ext, thread_ref);
    let base_slot = info.wrapping_add(1);
    // SAFETY: caller guarantees `info` points to a writable `IO_PRIORITY_INFO` (4 u32s).
    unsafe { base_slot.write_unaligned(base_prio) };
    let page_slot = info.wrapping_add(2);
    // SAFETY: caller guarantees `info` points to a writable `IO_PRIORITY_INFO` (4 u32s).
    unsafe { page_slot.write_unaligned(page) };
    let io_slot = info.wrapping_add(3);
    // SAFETY: caller guarantees `info` points to a writable `IO_PRIORITY_INFO` (4 u32s).
    unsafe { io_slot.write_unaligned(io) };
    STATUS_SUCCESS
}

/// [`IoGetRequestorProcessId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetrequestorprocessid):
/// the id of the process [`irp::IoGetRequestorProcess`] names; zero
/// for a request no thread made.
///
/// # Safety
/// As [`irp::IoGetRequestorProcess`].
pub(crate) unsafe extern "C" fn IoGetRequestorProcessId(irp: *mut IRP) -> u32 {
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let process = irp::requestor_process(&view);
    if process.is_null() {
        return 0;
    }
    // SAFETY: `process` is a live `SafeBody` `Process`.
    let pid = unsafe { &*process }.pid();
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Windows IoGetRequestorProcessId returns the low 32 bits of the process ID"
    )]
    {
        pid as u32
    }
}

/// [`IoGetInitiatorProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetinitiatorprocess):
/// the process that initiated creating `file_object`, if different from
/// the current process. NK attaches no separate initiator-process context
/// to file objects, so this returns null (as Windows does when none was
/// recorded).
///
/// # Safety
/// `file_object` is null or a live `FILE_OBJECT`.
pub(crate) unsafe extern "C" fn IoGetInitiatorProcess(
    _file_object: *mut FILE_OBJECT,
) -> *mut c_void {
    core::ptr::null_mut()
}

/// [`IoGetRequestorSessionId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetrequestorsessionid):
/// session id of the process that originated `irp`. On Windows, when
/// `IoGetRequestorProcess(irp)` is null this writes `u32::MAX` (`-1`) and
/// returns `STATUS_UNSUCCESSFUL`; when the process has no session
/// (`EPROCESS.Session == NULL`, as for the System process on Windows and NK)
/// `MmGetSessionIdEx` writes `u32::MAX` (`-1`) and returns `STATUS_SUCCESS`.
///
/// # Safety
/// `irp` is a live IRP; `session_id` is writable.
pub(crate) unsafe extern "C" fn IoGetRequestorSessionId(
    irp: *mut IRP,
    session_id: *mut u32,
) -> NTSTATUS {
    if irp.is_null() || session_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let process = irp::requestor_process(&view);
    if process.is_null() {
        // SAFETY: checked non-null; per the contract.
        unsafe { session_id.write_unaligned(u32::MAX) };
        return STATUS_UNSUCCESSFUL;
    }
    // SAFETY: `process` is a live `EPROCESS` from `requestor_process`.
    let sid = unsafe { &*process }.session_id_opt().unwrap_or(u32::MAX);
    // SAFETY: checked non-null; per the contract.
    unsafe { session_id.write_unaligned(sid) };
    STATUS_SUCCESS
}

/// [`IoIncrementKeepAliveCount`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioincrementkeepalivecount):
/// keep a packaged/app process awake while I/O is in flight. NK runs no
/// packaged processes, so this succeeds without modifying process state
/// (as on Windows for system and desktop processes).
pub(crate) extern "C" fn IoIncrementKeepAliveCount(
    _file_object: *mut FILE_OBJECT,
    _process: *mut crate::process::process::Process,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// [`IoDecrementKeepAliveCount`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iodecrementkeepalivecount):
/// counterpart of [`IoIncrementKeepAliveCount`].
pub(crate) extern "C" fn IoDecrementKeepAliveCount(
    _file_object: *mut FILE_OBJECT,
    _process: *mut crate::process::process::Process,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// [`IoIs32bitProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iois32bitprocess):
/// whether the request comes from a 32-bit process, whose structures
/// a driver must then read as 32-bit ones. Windows answers by the
/// requestor's process (the caller's, with no IRP) having a WOW64
/// side. NK runs no 32-bit code and no process has one: no.
pub(crate) extern "C" fn IoIs32bitProcess(_irp: *mut IRP) -> u8 {
    0
}

/// Bounds `(low, high)` of the current kernel stack, or `(0, 0)` if unknown.
fn current_stack_limits() -> (usize, usize) {
    let here = 0u8;
    crate::kcore::unwind::stack_holding((&raw const here).addr() as u64).map_or((0, 0), |stack| {
        (
            crate::rt::usize_from_u64(stack.base),
            crate::rt::usize_from_u64(stack.top),
        )
    })
}

/// [`IoGetStackLimits`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetstacklimits):
/// write the bounds of the stack the caller is running on.
///
/// # Safety
/// Both pointers are writable.
pub(crate) unsafe extern "C" fn IoGetStackLimits(low_limit: *mut usize, high_limit: *mut usize) {
    let (low, high) = current_stack_limits();
    // SAFETY: caller guarantees `low_limit` is writable.
    unsafe { low_limit.write_unaligned(low) };
    // SAFETY: caller guarantees `high_limit` is writable.
    unsafe { high_limit.write_unaligned(high) };
}

/// [`IoWithinStackLimits`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowithinstacklimits):
/// whether `[region_start, region_start + region_size)` lies inside the
/// current stack's bounds.
pub(crate) extern "C" fn IoWithinStackLimits(region_start: usize, region_size: usize) -> u32 {
    let (low, high) = current_stack_limits();
    let Some(end) = region_start.checked_add(region_size) else {
        return 0;
    };
    u32::from(low < high && region_start >= low && end <= high)
}

/// [`IoGetSilo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetsilo):
/// return the silo associated with `file_object` (always null = host silo).
pub(crate) extern "C" fn IoGetSilo(_file_object: *mut FILE_OBJECT) -> *mut c_void {
    core::ptr::null_mut()
}

/// [`IoGetTransactionParameterBlock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogettransactionparameterblock):
/// return the KTM transaction parameter block for `file_object`, or null if
/// the file was not opened in a transaction.
///
/// # Safety
/// `file_object` must be null or a live `FILE_OBJECT` referenced by the caller.
pub(crate) unsafe extern "C" fn IoGetTransactionParameterBlock(
    file_object: *mut FILE_OBJECT,
) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe { super::file::txn_parameter_block(file_object) }
}

/// [`IoSetIoPriorityHint`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetiopriorityhint):
/// record an I/O priority hint (`0..5`) in `irp.Flags`.
///
/// # Safety
/// `irp` is a live IRP owned by the caller.
pub(crate) unsafe extern "C" fn IoSetIoPriorityHint(irp: *mut IRP, hint: u32) -> NTSTATUS {
    if irp.is_null() || hint >= 5 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let next = (view.flags() & 0xFFF1_FFFF) | ((hint + 1) << 17);
    view.set_flags(next);
    STATUS_SUCCESS
}

/// [`IoSetIoPriorityHintIntoFileObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetiopriorityhintintofileobject).
pub(crate) extern "C" fn IoSetIoPriorityHintIntoFileObject(
    file_object: *mut FILE_OBJECT,
    hint: u32,
) -> NTSTATUS {
    if file_object.is_null() || hint >= 5 {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// Record an I/O priority hint (`0..5`) in `thread`'s `CrossThreadFlags`.
fn set_thread_io_priority_hint(thread: &crate::kcore::thread::Thread, hint: u32) -> NTSTATUS {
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

/// [`IoSetIoPriorityHintIntoThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetiopriorityhintintothread).
///
/// # Safety
/// `thread` is a live `ETHREAD`.
pub(crate) unsafe extern "C" fn IoSetIoPriorityHintIntoThread(
    thread: *mut crate::kcore::thread::Thread,
    hint: u32,
) -> NTSTATUS {
    if thread.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    set_thread_io_priority_hint(unsafe { &*thread }, hint)
}

/// [`IoApplyPriorityInfoThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioapplypriorityinfothread):
/// capture the current thread priority into `output` (if non-null) and apply
/// `input` (if non-null) to `thread`.
///
/// # Safety
/// `input` and `output` are null or point to 16-byte `IO_PRIORITY_INFO`
/// structs; `thread` is null or a live `ETHREAD`.
pub(crate) unsafe extern "C" fn IoApplyPriorityInfoThread(
    input: *const u32,
    output: *mut u32,
    thread: *mut crate::kcore::thread::Thread,
) -> NTSTATUS {
    let apply = |target_ref: Option<&crate::kcore::thread::Thread>| {
        if !output.is_null() {
            let [base_prio, page, io] = retrieve_priority_info(None, || false, target_ref);
            // SAFETY: caller guarantees non-null `output` points to writable 16-byte `IO_PRIORITY_INFO`.
            unsafe { output.write_unaligned(16) };
            let base_slot = output.wrapping_add(1);
            // SAFETY: caller guarantees non-null `output` points to writable 16-byte `IO_PRIORITY_INFO`.
            unsafe { base_slot.write_unaligned(base_prio) };
            let page_slot = output.wrapping_add(2);
            // SAFETY: caller guarantees non-null `output` points to writable 16-byte `IO_PRIORITY_INFO`.
            unsafe { page_slot.write_unaligned(page) };
            let io_slot = output.wrapping_add(3);
            // SAFETY: caller guarantees non-null `output` points to writable 16-byte `IO_PRIORITY_INFO`.
            unsafe { io_slot.write_unaligned(io) };
        }
        if !input.is_null() {
            let io_slot = input.wrapping_add(3);
            // SAFETY: caller guarantees non-null `input` points to readable 16-byte `IO_PRIORITY_INFO`.
            let io_prio = unsafe { io_slot.read_unaligned() };
            if io_prio < 5
                && let Some(t) = target_ref
            {
                let _ = set_thread_io_priority_hint(t, io_prio);
            }
        }
        STATUS_SUCCESS
    };
    if thread.is_null() {
        crate::kcore::thread::with_running_thread(|t| apply(Some(t))).unwrap_or_else(|| apply(None))
    } else {
        // SAFETY: caller guarantees non-null `thread` is a live `ETHREAD`.
        apply(Some(unsafe { &*thread }))
    }
}

/// [`IoSetHardErrorOrVerifyDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetharderrororverifydevice):
/// note, on the thread that made the request, the device a file
/// system is to verify or that a hard error is about. A request no
/// thread made notes nothing, as on Windows. The note is kept where
/// Windows keeps it (`ETHREAD.DeviceToVerify`); nothing of NK's reads
/// it yet, there being no file system to ask
/// (`IoGetDeviceToVerify`) and no hard-error pop-ups.
///
/// # Safety
/// `irp` is a live IRP whose thread, if it names one, is a live
/// thread.
pub(crate) unsafe extern "C" fn IoSetHardErrorOrVerifyDevice(
    irp: *mut IRP,
    device: *mut DEVICE_OBJECT,
) {
    // SAFETY: caller guarantees `irp` is a live `IRP`.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let thread = view.thread().cast::<u8>();
    if !thread.is_null() {
        let slot = thread
            .wrapping_add(DEVICE_TO_VERIFY)
            .cast::<*mut DEVICE_OBJECT>();
        // SAFETY: `irp`'s non-null `Thread` is a live `ETHREAD` whose `DeviceToVerify` slot is writable.
        unsafe { slot.write(device) };
    }
}

/// [`IoValidateDeviceIoControlAccess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iovalidatedeviceiocontrolaccess):
/// verify that the requestor of an I/O or file-system control IRP has
/// the read/write access bits `required_access` asks for (`FILE_READ_ACCESS`
/// = 1, `FILE_WRITE_ACCESS` = 2). Kernel-mode requests always succeed;
/// user-mode requests are checked against the current stack location's
/// `SL_READ_ACCESS_GRANTED` / `SL_WRITE_ACCESS_GRANTED` flags, as on Windows.
///
/// # Safety
/// `irp` is a live IRP with a valid current stack location.
pub(crate) unsafe extern "C" fn IoValidateDeviceIoControlAccess(
    irp: *mut IRP,
    required_access: u32,
) -> NTSTATUS {
    const FILE_READ_ACCESS: u32 = 1;
    const FILE_WRITE_ACCESS: u32 = 2;
    if irp.is_null() || required_access & !(FILE_READ_ACCESS | FILE_WRITE_ACCESS) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let Some(location) = view.current_location() else {
        return STATUS_INVALID_PARAMETER;
    };
    let major = location.major_function();
    if !matches!(
        major,
        IRP_MJ_DEVICE_CONTROL | IRP_MJ_INTERNAL_DEVICE_CONTROL | IRP_MJ_FILE_SYSTEM_CONTROL
    ) {
        return STATUS_INVALID_PARAMETER;
    }
    if view.requestor_mode_raw() == KERNEL_MODE || required_access == 0 {
        return STATUS_SUCCESS;
    }
    let flags = location.flags();
    if required_access & FILE_READ_ACCESS != 0 && flags & SL_READ_ACCESS_GRANTED == 0 {
        return STATUS_ACCESS_DENIED;
    }
    if required_access & FILE_WRITE_ACCESS != 0 && flags & SL_WRITE_ACCESS_GRANTED == 0 {
        return STATUS_ACCESS_DENIED;
    }
    STATUS_SUCCESS
}

/// [`IoRecordIoAttribution`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iorecordioattribution):
/// charge disk I/O to the process an attribution handle stands for.
/// The information must be version 1 (`STATUS_REVISION_MISMATCH`), as
/// Windows checks first. NK attributes no I/O and gives out no
/// handle ([`super::irpext::IoGetIoAttributionHandle`] finds none), so
/// whatever is passed names nothing: `STATUS_INVALID_HANDLE`, Windows'
/// answer for a handle it does not know.
///
/// # Safety
/// `information` points to an `IO_ATTRIBUTION_INFORMATION`.
pub(crate) unsafe extern "C" fn IoRecordIoAttribution(
    _handle: *mut c_void,
    information: *const u32,
) -> NTSTATUS {
    // SAFETY: per the contract: the structure begins with its version.
    if unsafe { information.read_unaligned() } != 1 {
        return STATUS_REVISION_MISMATCH;
    }
    STATUS_INVALID_HANDLE
}

/// `IoComputeRedirectionTrustLevel`: compute the redirection trust level
/// (`1` = standard user, `2` = kernel/admin/system) for a reparse/symlink
/// traversal.
///
/// # Safety
/// `subject_context` is null or a valid `SECURITY_SUBJECT_CONTEXT`;
/// `trust_level` is writable.
pub(crate) unsafe extern "C" fn IoComputeRedirectionTrustLevel(
    _irp: *mut IRP,
    access_mode: i8,
    subject_context: *const nk_ntabi::se::SECURITY_SUBJECT_CONTEXT,
    trust_level: *mut u32,
) -> NTSTATUS {
    if trust_level.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if access_mode == KERNEL_MODE {
        // SAFETY: per caller contract.
        unsafe { trust_level.write_unaligned(2) };
        return STATUS_SUCCESS;
    }
    let is_admin = if subject_context.is_null() {
        let subject = crate::security::token::SubjectContext::capture();
        subject
            .effective()
            .is_some_and(|tok| crate::security::token::is_token_admin(tok.token()))
    } else {
        // SAFETY: `subject_context` points to a captured `SECURITY_SUBJECT_CONTEXT` per contract.
        unsafe { crate::security::token::effective_body(subject_context) }
            .is_some_and(|tb| crate::security::token::is_token_admin(tb.token()))
    };
    // SAFETY: `trust_level` is writable per caller contract.
    unsafe { trust_level.write_unaligned(if is_admin { 2 } else { 1 }) };
    STATUS_SUCCESS
}

/// `IoCheckRedirectionTrustLevel`: verify whether the caller's token trusts
/// following a redirection of `trust_level`.
///
/// # Safety
/// `subject_context` is null or a valid `SECURITY_SUBJECT_CONTEXT`.
pub(crate) unsafe extern "C" fn IoCheckRedirectionTrustLevel(
    trust_level: u32,
    access_mode: i8,
    _subject_context: *const nk_ntabi::se::SECURITY_SUBJECT_CONTEXT,
    flags: u32,
) -> NTSTATUS {
    if access_mode == KERNEL_MODE || (flags & !2) == 0 || trust_level >= 1 {
        return STATUS_SUCCESS;
    }
    STATUS_ACCESS_DENIED
}

/// [`IoRaiseHardError`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioraiseharderror):
/// headless kernel has no interactive hard-error pop-up daemon, so record a
/// warning and complete `irp` (matching Windows when thread hard-error mode is
/// disabled or no popup can be queued).
///
/// # Safety
/// `irp`, if non-null, is a live IRP owned by the caller.
pub(crate) unsafe extern "C" fn IoRaiseHardError(
    irp: *mut IRP,
    _vpb: *mut VPB,
    real_device: *mut DEVICE_OBJECT,
) {
    if irp.is_null() {
        return;
    }
    // SAFETY: per caller contract.
    let view = unsafe { DrvIrp::from_driver(irp) };
    let st = view.status();
    kprintln!(
        "io: IoRaiseHardError irp={irp:p} dev={real_device:p} status={:#x}",
        st.cast_unsigned()
    );
    if view.flags() & IRP_SYNCHRONOUS_PAGING_IO != 0 {
        view.set_information(0);
    }
    // SAFETY: per caller contract.
    unsafe { irp::complete(irp, 1) };
}

/// [`IoRaiseInformationalHardError`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioraiseinformationalharderror):
/// log an informational hard error and return `0` (FALSE: no interactive popup
/// was queued).
///
/// # Safety
/// `string` is null or a valid `UNICODE_STRING`.
pub(crate) unsafe extern "C" fn IoRaiseInformationalHardError(
    error_status: NTSTATUS,
    _string: *const UNICODE_STRING,
    _thread: *mut crate::kcore::thread::Thread,
) -> u8 {
    kprintln!(
        "io: IoRaiseInformationalHardError status={:#x}",
        error_status.cast_unsigned()
    );
    0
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
            let prio_none = unsafe { IoGetIoPriorityHint(request) };
            // SAFETY: `request` is the test's live IRP.
            let paging_none = unsafe { IoGetPagingIoPriority(request) };
            // SAFETY: `request` is the test's live IRP.
            let pid_none = unsafe { IoGetRequestorProcessId(request) };
            if prio_none != IO_PRIORITY_NORMAL
                || paging_none != IO_PAGING_PRIORITY_INVALID
                || pid_none != 0
                || IoIs32bitProcess(request) != 0
                || IoIs32bitProcess(core::ptr::null_mut()) != 0
            {
                return Err("an IRP no thread made was not answered for as one");
            }
            let before = noted();
            // SAFETY: `request` is the test's live IRP and `device` is a local test pointer.
            unsafe { IoSetHardErrorOrVerifyDevice(request, device) };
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
            let prio_low = unsafe { IoGetIoPriorityHint(request) };
            // SAFETY: `request` is the test's live IRP bound to the current thread.
            let pid_sys = unsafe { IoGetRequestorProcessId(request) };
            if prio_low != IO_PRIORITY_LOW || u64::from(pid_sys) != system || system == 0 {
                return Err("a thread's request does not say its priority and its process");
            }
            req_view.set_flags(IRP_PAGING_IO | 5 << 17);
            // SAFETY: `request` is the test's live IRP.
            let paging_high = unsafe { IoGetPagingIoPriority(request) };
            // SAFETY: `request` is the test's live IRP.
            let prio_high = unsafe { IoGetIoPriorityHint(request) };
            if paging_high != IO_PAGING_PRIORITY_HIGH || prio_high != 4 {
                return Err("a paging request does not say its priority");
            }
            // SAFETY: `request` is the test's live IRP bound to the current thread.
            unsafe { IoSetHardErrorOrVerifyDevice(request, device) };
            let after = noted();
            // SAFETY: restore `DeviceToVerify` on the current thread.
            unsafe { IoSetHardErrorOrVerifyDevice(request, before) };
            if after != device || noted() != before {
                return Err("the device to verify was not noted on the request's thread");
            }
            // The stack this runs on holds a local, and is the thread's.
            let (mut low, mut high) = (1usize, 1usize);
            // SAFETY: `low` and `high` are local writable `usize` variables.
            unsafe { IoGetStackLimits(&raw mut low, &raw mut high) };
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
            let attr_v2 = unsafe { IoRecordIoAttribution(handle, &raw const version_two) };
            // SAFETY: `version_one` is a readable local `u32`.
            let attr_v1 = unsafe { IoRecordIoAttribution(handle, &raw const version_one) };
            // SAFETY: `request` is the test's live IRP and `handle` is writable.
            let attr_get =
                unsafe { super::super::irpext::IoGetIoAttributionHandle(request, &raw mut handle) };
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
            if unsafe { IoValidateDeviceIoControlAccess(request, 1) } != STATUS_INVALID_PARAMETER {
                return Err("IoValidateDeviceIoControlAccess accepted a non-control IRP");
            }
            loc.set_major_function(IRP_MJ_DEVICE_CONTROL);
            req_view.set_requestor_mode(crate::syscall::capture::PreviousMode::Kernel);
            // SAFETY: `request` is the test's live IRP with a valid current stack location.
            if unsafe { IoValidateDeviceIoControlAccess(request, 3) } != STATUS_SUCCESS {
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
            let acc_r = unsafe { IoValidateDeviceIoControlAccess(request, 1) };
            // SAFETY: `request` is the test's live IRP.
            let acc_w = unsafe { IoValidateDeviceIoControlAccess(request, 2) };
            // SAFETY: `request` is the test's live IRP.
            let acc_bad = unsafe { IoValidateDeviceIoControlAccess(request, 4) };
            if acc_r != STATUS_ACCESS_DENIED
                || acc_w != STATUS_ACCESS_DENIED
                || acc_bad != STATUS_INVALID_PARAMETER
            {
                return Err("IoValidateDeviceIoControlAccess missed a denied or invalid access");
            }
            loc.set_flags(SL_READ_ACCESS_GRANTED);
            // SAFETY: `request` is the test's live IRP.
            let gr_r = unsafe { IoValidateDeviceIoControlAccess(request, 1) };
            // SAFETY: `request` is the test's live IRP.
            let gr_w = unsafe { IoValidateDeviceIoControlAccess(request, 2) };
            if gr_r != STATUS_SUCCESS || gr_w != STATUS_ACCESS_DENIED {
                return Err("IoValidateDeviceIoControlAccess mischecked SL_READ_ACCESS_GRANTED");
            }
            loc.set_flags(SL_READ_ACCESS_GRANTED | SL_WRITE_ACCESS_GRANTED);
            // SAFETY: `request` is the test's live IRP.
            if unsafe { IoValidateDeviceIoControlAccess(request, 3) } != STATUS_SUCCESS {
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
            let t_acc = unsafe { IoValidateDeviceIoControlAccess(t_irp, 1) };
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
