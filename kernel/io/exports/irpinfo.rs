//! WDK driver DDI exports extracted from `kernel/io/irpinfo.rs`.

#![allow(non_snake_case)]

use super::super::irp::{self, DrvIrp};
use super::super::irpinfo::*;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;
use nk_ntabi::thread::DEVICE_TO_VERIFY;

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
    unsafe { super::super::file::txn_parameter_block(file_object) }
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
/// handle ([`super::super::irpext::IoGetIoAttributionHandle`] finds none), so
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
    _audit_info: *mut core::ffi::c_void,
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
/// have a system thread tell the user, without waiting. False if nobody
/// will be told.
///
/// # Safety
/// `string` is null or a valid `UNICODE_STRING`; `thread` is null or a live
/// thread object.
pub(crate) unsafe extern "C" fn IoRaiseInformationalHardError(
    error_status: NTSTATUS,
    string: *const UNICODE_STRING,
    thread: *mut crate::kcore::thread::Thread,
) -> u8 {
    let disabled = if thread.is_null() {
        crate::process::thread_hard_errors_disabled(&crate::kcore::thread::CurrentThread::current())
    } else {
        // SAFETY: per the contract, a live thread object (`SafeBody`).
        crate::process::thread_hard_errors_disabled(unsafe { &*thread })
    };
    if disabled {
        return 0;
    }
    let text = if string.is_null() {
        None
    } else {
        // SAFETY: per the contract, a valid string.
        match unsafe {
            crate::syscall::capture::ddi::capture_unicode_string(
                string,
                crate::syscall::capture::PreviousMode::Kernel,
            )
        } {
            Ok(text) => Some(text),
            Err(_) => return 0,
        }
    };
    u8::from(crate::executive::harderror::inform(
        error_status.cast_unsigned(),
        text,
    ))
}
