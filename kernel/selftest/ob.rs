//! Tests of reference-counted objects and kernel handles.

use crate::object::{handle, object};
use crate::test::{Group, Report};
use nk_bootinfo::BootInfo;

pub(super) static GROUP: Group = Group {
    names: &[
        "ob.memory-events",
        "ob.types",
        "ob.references",
        "ob.references-smp",
        "ob.handles",
        "ob.thread",
        "ps.system",
        "ps.identity",
        "ps.attach",
        "ps.thread-information",
        "ps.next-process",
        "ps.quota",
        "ps.token",
        "ob.namespace.paths",
        "ps.silo",
        "ps.job-server-silo",
        "ps.silo-monitor",
        "ps.silo-smp",
        "ob.namespace.links",
        "ob.namespace.name-info",
        "ob.handle-access",
        "ob.event-handle",
        "ob.directory-handle",
        "ob.security",
        "ob.security-store",
        "ob.security-store-smp",
        "ob.file-ext",
    ],
    run,
    manual: false,
};

fn counted(r: &mut Report, name: &str, what: &str, result: Result<u32, &'static str>) {
    match result {
        Ok(n) => r.ok_with(name, format_args!("{what} {n}")),
        Err(why) => r.fail(name, format_args!("{why}")),
    }
}

/// The notification events Windows' memory manager makes in
/// `\KernelObjects` (`MiMemoryEventNames`), opened by name as services
/// and drivers open them, each in the state of a machine with memory and
/// commit to spare, and with Windows' access list (`MiCreateMemoryEventSD`):
/// anyone may wait on and query them, only SYSTEM and administrators set
/// them. Also the debugger subsystem's `SystemErrorPortReady`, with its own
/// access list (`DbgkpCreateNotificationEvent`).
fn memory_events() -> Result<(), &'static str> {
    use crate::syscall::zw::{ZwOpenEvent, ZwQuerySecurityObject, ZwWaitForSingleObject};
    use nk_ntabi::io::UNICODE_STRING;
    use nk_ntabi::ob::{Handle, OBJ_KERNEL_HANDLE, OBJECT_ATTRIBUTES};
    use nk_ntabi::status::STATUS_SUCCESS;
    const SYNCHRONIZE_QUERY_READ_CONTROL: u32 = 0x0012_0001;
    const DACL_SECURITY_INFORMATION: u32 = 4;
    let dacl_of = |sddl: &str| -> Result<alloc::vec::Vec<u8>, &'static str> {
        let sd = nk_security::sddl::parse(sddl).map_err(|_| "the SDDL does not parse")?;
        let parts = nk_security::parse_relative(&sd).ok_or("no descriptor")?;
        Ok(parts.dacl().ok_or("no DACL")?.to_vec())
    };
    let memory = dacl_of(crate::object::MEMORY_EVENT_SDDL)?;
    let error_port = dacl_of(&crate::object::error_port_ready_sddl())?;
    for (name, signalled, want) in [
        ("LowPagedPoolCondition", false, &memory),
        ("HighPagedPoolCondition", true, &memory),
        ("LowNonPagedPoolCondition", false, &memory),
        ("HighNonPagedPoolCondition", true, &memory),
        ("LowMemoryCondition", false, &memory),
        ("HighMemoryCondition", true, &memory),
        ("LowCommitCondition", true, &memory),
        ("HighCommitCondition", false, &memory),
        ("MaximumCommitCondition", false, &memory),
        ("MemoryErrors", false, &memory),
        ("PhysicalMemoryChange", false, &memory),
        // No error port is registered yet when the tests run.
        ("SystemErrorPortReady", false, &error_port),
    ] {
        let path: alloc::vec::Vec<u16> = alloc::format!("\\KernelObjects\\{name}")
            .encode_utf16()
            .collect();
        let bytes = u16::try_from(path.len() * 2).map_err(|_| "name too long")?;
        let text = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: path.as_ptr().cast_mut(),
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw const text,
            Attributes: OBJ_KERNEL_HANDLE,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut event = Handle::NULL;
        let now = 0i64;
        // SAFETY: the attributes, the name and the outputs are locals.
        let opened = unsafe {
            ZwOpenEvent(
                &raw mut event,
                SYNCHRONIZE_QUERY_READ_CONTROL,
                &raw const oa,
            )
        };
        if opened != STATUS_SUCCESS {
            kprintln!("selftest: \\KernelObjects\\{name}: {opened:#x}");
            return Err("a memory notification event is missing");
        }
        // SAFETY: a handle just opened; the timeout is a local.
        let waited = unsafe { ZwWaitForSingleObject(event, 0, &raw const now) };
        let mut sd = [0u8; 256];
        let mut needed = 0u32;
        // SAFETY: a handle just opened; the buffer and length are locals.
        let queried = unsafe {
            ZwQuerySecurityObject(
                event,
                DACL_SECURITY_INFORMATION,
                sd.as_mut_ptr().cast(),
                256,
                &raw mut needed,
            )
        };
        let _ = handle::close(event.as_u64());
        let dacl = nk_security::parse_relative(&sd).and_then(|p| p.dacl());
        if queried != STATUS_SUCCESS || dacl != Some(want.as_slice()) {
            kprintln!("selftest: \\KernelObjects\\{name}: security {queried:#x}");
            return Err("a memory notification event's access list is not Windows'");
        }
        if (waited == STATUS_SUCCESS) != signalled {
            kprintln!("selftest: \\KernelObjects\\{name}: wait {waited:#x}");
            return Err("a memory notification event is in the wrong state");
        }
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    r.check("ob.memory-events", memory_events);
    r.check("ob.types", object::type_test);
    counted(
        r,
        "ob.references",
        "references taken and dropped:",
        handle::reference_test(),
    );
    counted(
        r,
        "ob.references-smp",
        "references taken on several processors:",
        handle::shared_reference_test(),
    );
    counted(r, "ob.handles", "look-ups:", handle::handle_test());
    counted(r, "ob.thread", "waits:", handle::thread_test());
    r.check("ps.system", crate::process::process::self_test);
    counted(
        r,
        "ps.identity",
        "questions:",
        crate::process::process::identity_test(),
    );
    r.check("ps.attach", crate::process::process::attach_test);
    counted(
        r,
        "ps.thread-information",
        "calls:",
        crate::process::thread_information_test(),
    );
    r.check("ps.next-process", next_process_test);
    r.check("ps.quota", crate::process::process::quota_test);
    counted(
        r,
        "ps.token",
        "references taken:",
        crate::process::process::token_test(),
    );
    counted(r, "ps.silo", "calls:", crate::process::silo::self_test());
    r.check("ps.job-server-silo", job_server_silo);
    counted(
        r,
        "ps.silo-monitor",
        "calls:",
        crate::process::silo::monitor_test(),
    );
    counted(
        r,
        "ps.silo-smp",
        "monitors on several processors:",
        crate::process::silo::smp_test(),
    );
    counted(
        r,
        "ob.namespace.paths",
        "look-ups:",
        crate::object::paths_test(),
    );
    counted(
        r,
        "ob.namespace.links",
        "look-ups:",
        crate::object::links_test(),
    );
    r.check("ob.namespace.name-info", crate::object::name_info_test);
    counted(r, "ob.handle-access", "look-ups:", handle::access_test());
    counted(
        r,
        "ob.event-handle",
        "waits by handle:",
        crate::object::event::self_test(),
    );
    counted(
        r,
        "ob.directory-handle",
        "directories:",
        crate::object::directory::directory_test(),
    );
    r.check("ob.security", crate::object::security::self_test);
    counted(
        r,
        "ob.security-store",
        "descriptors logged:",
        crate::object::security::store_test(),
    );
    counted(
        r,
        "ob.security-store-smp",
        "descriptors logged on several processors:",
        crate::object::security::store_smp_test(),
    );
    r.check("ob.file-ext", file_ext_test);
}

/// Regression test, and
/// 1. Per-file-object context (`FsRtlInsertPerFileObjectContext`) and
///    `IoGetTransactionParameterBlock` remain intact during `IRP_MJ_CLOSE`
///    and can be removed by the driver in its close handler.
/// 2. `DeviceObjectHint` routes `IRP_MJ_CREATE` directly to the hinted lower
///    device, bypassing an attached upper filter, and rejects a device
///    not on the target stack with `STATUS_INVALID_DEVICE_OBJECT_PARAMETER`.
fn file_ext_test() -> Result<(), &'static str> {
    use crate::fsrtl::context::{FsRtlInsertPerFileObjectContext, FsRtlRemovePerFileObjectContext};
    use crate::io::{device, file, irp};
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use nk_ntabi::fsrtl::FSRTL_PER_FILEOBJECT_CONTEXT;
    use nk_ntabi::io::{
        DEVICE_OBJECT, DO_DEVICE_INITIALIZING, DRIVER_OBJECT, IRP, IRP_MJ_CLEANUP, IRP_MJ_CLOSE,
        IRP_MJ_CREATE, UNICODE_STRING,
    };
    use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_DEVICE_OBJECT_PARAMETER, STATUS_SUCCESS};

    static LOWER_CREATES: AtomicU32 = AtomicU32::new(0);
    static UPPER_CREATES: AtomicU32 = AtomicU32::new(0);
    static CLOSE_SAW_CTX: AtomicBool = AtomicBool::new(false);
    static CLOSE_SAW_TXN: AtomicBool = AtomicBool::new(false);
    static CTX_OWNER: u8 = 0;
    const FAKE_TXN: usize = 0xDEAD_BEE0;

    static MUT_CTX: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    /// # Safety
    /// Called as a driver dispatch routine with live `DEVICE_OBJECT` and `IRP`.
    unsafe extern "C" fn lower_dispatch(_dev: *mut DEVICE_OBJECT, req: *mut IRP) -> NTSTATUS {
        // SAFETY: live IRP passed by NK's I/O manager.
        unsafe {
            let loc = (*req).CurrentStackLocation;
            let major = (*loc).MajorFunction;
            let fo = (*loc).FileObject;
            if major == IRP_MJ_CREATE {
                LOWER_CREATES.fetch_add(1, Ordering::AcqRel);
                let ctx = core::ptr::with_exposed_provenance_mut::<FSRTL_PER_FILEOBJECT_CONTEXT>(
                    MUT_CTX.load(Ordering::Acquire),
                );
                if !ctx.is_null() {
                    let _ = FsRtlInsertPerFileObjectContext(fo, ctx);
                }
            } else if major == IRP_MJ_CLOSE {
                let owner = (&raw const CTX_OWNER).cast::<c_void>().cast_mut();
                let removed = FsRtlRemovePerFileObjectContext(fo, owner, core::ptr::null_mut());
                if !removed.is_null() {
                    CLOSE_SAW_CTX.store(true, Ordering::Release);
                }
                // SAFETY: `fo` is a live `FILE_OBJECT` pinned by the open handle.
                if file::txn_parameter_block(fo).addr() == FAKE_TXN {
                    CLOSE_SAW_TXN.store(true, Ordering::Release);
                }
            }
            (*req).IoStatus.Status = STATUS_SUCCESS;
            (*req).IoStatus.Information = 0;
            irp::IofCompleteRequest(req, 0);
        }
        STATUS_SUCCESS
    }

    /// # Safety
    /// Called as a driver dispatch routine with live `DEVICE_OBJECT` and `IRP`.
    unsafe extern "C" fn upper_dispatch(dev: *mut DEVICE_OBJECT, req: *mut IRP) -> NTSTATUS {
        // SAFETY: live IRP and filter device passed by NK's I/O manager.
        unsafe {
            let loc = (*req).CurrentStackLocation;
            if (*loc).MajorFunction == IRP_MJ_CREATE {
                UPPER_CREATES.fetch_add(1, Ordering::AcqRel);
            }
            let lower = (*dev).DeviceExtension.cast::<*mut DEVICE_OBJECT>().read();
            (*req).CurrentStackLocation = (*req).CurrentStackLocation.add(1);
            (*req).CurrentLocation += 1;
            irp::IofCallDriver(lower, req)
        }
    }

    LOWER_CREATES.store(0, Ordering::Relaxed);
    UPPER_CREATES.store(0, Ordering::Relaxed);
    CLOSE_SAW_CTX.store(false, Ordering::Relaxed);
    CLOSE_SAW_TXN.store(false, Ordering::Relaxed);

    let lower_drv = object::create(&object::DRIVER_TYPE, size_of::<DRIVER_OBJECT>())
        .ok_or("no memory for lower driver")?
        .cast::<DRIVER_OBJECT>();
    let upper_drv = object::create(&object::DRIVER_TYPE, size_of::<DRIVER_OBJECT>())
        .ok_or("no memory for upper driver")?
        .cast::<DRIVER_OBJECT>();
    let mut ctx_storage = FSRTL_PER_FILEOBJECT_CONTEXT {
        Links: nk_ntabi::ke::LIST_ENTRY {
            Flink: core::ptr::null_mut(),
            Blink: core::ptr::null_mut(),
        },
        OwnerId: (&raw const CTX_OWNER).cast::<c_void>().cast_mut(),
        InstanceId: core::ptr::null_mut(),
    };
    MUT_CTX.store((&raw mut ctx_storage).addr(), Ordering::Release);

    let mut lower_dev = core::ptr::null_mut();
    let mut upper_dev = core::ptr::null_mut();
    let mut stray_dev = core::ptr::null_mut();
    let name_u16: alloc::vec::Vec<u16> = "\\Device\\NkFileExtTest".encode_utf16().collect();
    let mut name_us = UNICODE_STRING {
        Length: (name_u16.len() * 2) as u16,
        MaximumLength: (name_u16.len() * 2) as u16,
        Buffer: name_u16.as_ptr().cast_mut(),
    };

    // SAFETY: local driver objects and device pointers live for the entire test.
    unsafe {
        for m in [IRP_MJ_CREATE, IRP_MJ_CLEANUP, IRP_MJ_CLOSE] {
            (*lower_drv).MajorFunction[m as usize] =
                crate::kcore::seh::DriverFn::some(lower_dispatch);
            (*upper_drv).MajorFunction[m as usize] =
                crate::kcore::seh::DriverFn::some(upper_dispatch);
        }

        if device::IoCreateDevice(
            lower_drv,
            0,
            &raw mut name_us,
            0x22,
            0,
            0,
            &raw mut lower_dev,
        ) != STATUS_SUCCESS
        {
            return Err("IoCreateDevice(lower) failed");
        }
        (*lower_dev)
            .Flags
            .fetch_and(!DO_DEVICE_INITIALIZING, Ordering::AcqRel);

        if device::IoCreateDevice(
            upper_drv,
            size_of::<*mut DEVICE_OBJECT>() as u32,
            core::ptr::null_mut(),
            0x22,
            0,
            0,
            &raw mut upper_dev,
        ) != STATUS_SUCCESS
        {
            device::IoDeleteDevice(lower_dev);
            return Err("IoCreateDevice(upper) failed");
        }
        let attached = device::IoAttachDeviceToDeviceStack(upper_dev, lower_dev);
        (*upper_dev)
            .DeviceExtension
            .cast::<*mut DEVICE_OBJECT>()
            .write(attached);
        (*upper_dev)
            .Flags
            .fetch_and(!DO_DEVICE_INITIALIZING, Ordering::AcqRel);

        if device::IoCreateDevice(
            lower_drv,
            0,
            core::ptr::null_mut(),
            0x22,
            0,
            0,
            &raw mut stray_dev,
        ) != STATUS_SUCCESS
        {
            device::IoDetachDevice(lower_dev);
            device::IoDeleteDevice(upper_dev);
            device::IoDeleteDevice(lower_dev);
            return Err("IoCreateDevice(stray) failed");
        }
        (*stray_dev)
            .Flags
            .fetch_and(!DO_DEVICE_INITIALIZING, Ordering::AcqRel);
    };
    let res = {
        let req = file::OpenRequest::new("\\Device\\NkFileExtTest");
        // 1. Invalid off-stack DeviceObjectHint must be rejected.
        let bad_extra = file::Extra {
            driver_ctx: file::DriverCreateContext {
                device_object_hint: stray_dev,
                ..file::DriverCreateContext::EMPTY
            },
            ..Default::default()
        };
        // SAFETY: kernel-mode test request.
        let krq = unsafe { crate::syscall::capture::Requestor::kernel() };
        let bad = file::open_pending_as(&req, &name_u16, &bad_extra, &krq)
            .and_then(|(p, r)| p.publish().map(|(h, _)| (h, r)));

        // 2. Valid lower-device hint bypasses upper filter AND preserves
        //    per-file context + txn block through IRP_MJ_CLOSE.
        let good_extra = file::Extra {
            driver_ctx: file::DriverCreateContext {
                device_object_hint: lower_dev,
                txn_parameters: nk_ntabi::sentinel_ptr(FAKE_TXN),
                ..file::DriverCreateContext::EMPTY
            },
            ..Default::default()
        };
        let good = file::open_pending_as(&req, &name_u16, &good_extra, &krq)
            .and_then(|(p, r)| p.publish().map(|(h, _)| (h, r)));
        if let Ok((h, _)) = good {
            let _ = file::close(h);
        }

        // SAFETY: devices created above have no open files remaining.
        unsafe {
            device::IoDetachDevice(lower_dev);
            device::IoDeleteDevice(upper_dev);
            device::IoDeleteDevice(stray_dev);
            device::IoDeleteDevice(lower_dev);
        }

        if bad != Err(STATUS_INVALID_DEVICE_OBJECT_PARAMETER) {
            Err("off-stack DeviceObjectHint was not rejected")
        } else if good.is_err() {
            Err("hinted create on lower device failed")
        } else if UPPER_CREATES.load(Ordering::Acquire) != 0 {
            Err("DeviceObjectHint did not bypass upper filter")
        } else if LOWER_CREATES.load(Ordering::Acquire) != 1 {
            Err("DeviceObjectHint did not reach lower device")
        } else if !CLOSE_SAW_CTX.load(Ordering::Acquire) {
            Err("per-file context was missing during IRP_MJ_CLOSE")
        } else if !CLOSE_SAW_TXN.load(Ordering::Acquire) {
            Err("txn parameter block was missing during IRP_MJ_CLOSE")
        } else {
            open_proc_failure_does_not_call_close()
        }
    };
    MUT_CTX.store(0, Ordering::Release);
    for drv in [upper_drv, lower_drv] {
        // SAFETY: local driver objects created above with no remaining devices.
        unsafe { object::dereference(drv.cast()) };
    }
    res
}

/// When `OpenProcedure` refuses the first open (`HandleCount` `0 -> 1`),
/// `CloseProcedure` must not be invoked.
fn open_proc_failure_does_not_call_close() -> Result<(), &'static str> {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicU32, Ordering};
    use nk_ntabi::status::{NTSTATUS, STATUS_ACCESS_DENIED, STATUS_SUCCESS};

    static OPENS: AtomicU32 = AtomicU32::new(0);
    static CLOSES: AtomicU32 = AtomicU32::new(0);

    /// # Safety
    /// Invoked by `win32::invoke_callout`; ignores pointer parameters.
    unsafe extern "C" fn test_win32_callout(
        _context: *mut c_void,
        callout_type: u32,
        _params: *mut c_void,
    ) -> NTSTATUS {
        match callout_type {
            0x10 => {
                OPENS.fetch_add(1, Ordering::AcqRel);
                STATUS_ACCESS_DENIED
            }
            0x0D => {
                CLOSES.fetch_add(1, Ordering::AcqRel);
                STATUS_SUCCESS
            }
            _ => STATUS_SUCCESS,
        }
    }

    let Some(raw) = object::create(&object::WINDOW_STATION_TYPE, 16) else {
        return Err("object::create for OpenProcedure refusal test failed");
    };
    OPENS.store(0, Ordering::Release);
    CLOSES.store(0, Ordering::Release);
    // SAFETY: `raw` is a newly created `WINDOW_STATION_TYPE` object with 1 ref
    // and `test_win32_callout` is a static `Win32CalloutFn` cleared below.
    let obj = unsafe {
        crate::process::win32::PsEstablishWin32Callouts(test_win32_callout as *const c_void);
        object::ObRef::adopt(raw)
    };
    let res = handle::PendingHandle::reserve_untyped(
        &obj,
        0,
        nk_object::handles::Attributes::default(),
        true,
    );
    drop(obj);
    crate::process::win32::clear_for_test();
    if !matches!(res, Err(STATUS_ACCESS_DENIED)) {
        return Err("PendingHandle::reserve_untyped did not propagate OpenProcedure error");
    }
    if OPENS.load(Ordering::Acquire) != 1 || CLOSES.load(Ordering::Acquire) != 0 {
        return Err("failed first OpenProcedure unexpectedly invoked CloseProcedure");
    }
    token_pseudo_handle_type_gating()
}

/// Token pseudo-handles (`-4`/`-5`/`-6`) must only resolve when the caller
/// asks for `TOKEN_TYPE`; untyped (`NULL`) and non-token lookups must fail
/// with `STATUS_INVALID_HANDLE`.
fn token_pseudo_handle_type_gating() -> Result<(), &'static str> {
    use core::ffi::c_void;
    use nk_ntabi::io::KERNEL_MODE;
    use nk_ntabi::ob::Handle;
    use nk_ntabi::status::{STATUS_INVALID_HANDLE, STATUS_SUCCESS};

    let try_ref =
        |h: Handle, access: u32, ty: *const object::ObjectType| -> nk_ntabi::status::NTSTATUS {
            let mut obj: *mut c_void = core::ptr::null_mut();
            // SAFETY: kernel-mode lookup with valid output pointer; release any returned ref.
            unsafe {
                let st = handle::ObReferenceObjectByHandle(
                    h,
                    access,
                    ty,
                    KERNEL_MODE,
                    &raw mut obj,
                    core::ptr::null_mut(),
                );
                if !obj.is_null() {
                    object::dereference(obj.cast());
                }
                st
            }
        };
    for h in [
        Handle::CURRENT_PROCESS_TOKEN,
        Handle::CURRENT_THREAD_TOKEN,
        Handle::CURRENT_EFFECTIVE_TOKEN,
    ] {
        if try_ref(h, 0, core::ptr::null()) != STATUS_INVALID_HANDLE {
            return Err("untyped ObReferenceObjectByHandle accepted token pseudo-handle");
        }
        if try_ref(h, 0, &raw const object::EVENT_TYPE) != STATUS_INVALID_HANDLE {
            return Err("non-token ObReferenceObjectByHandle did not return INVALID_HANDLE");
        }
    }
    if try_ref(
        Handle::CURRENT_PROCESS_TOKEN,
        0x0008, // TOKEN_QUERY
        &raw const object::TOKEN_TYPE,
    ) != STATUS_SUCCESS
    {
        return Err("TOKEN_TYPE ObReferenceObjectByHandle rejected CURRENT_PROCESS_TOKEN");
    }
    Ok(())
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];

/// `ps.next-process`: `ZwGetNextProcess` as a driver calls it. A flag bit
/// other than reverse is `STATUS_INVALID_PARAMETER`; forward from no
/// process opens the first (System), and nothing comes before the first.
fn next_process_test() -> Result<(), &'static str> {
    use crate::syscall::zw;
    use nk_ntabi::ob::{Handle, OBJ_KERNEL_HANDLE};
    use nk_ntabi::status::{STATUS_INVALID_PARAMETER, STATUS_NO_MORE_ENTRIES, STATUS_SUCCESS};
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let mut first = Handle::NULL;
    let mut before = Handle::NULL;
    // SAFETY: kernel-mode `ZwGetNextProcess` writing to a local.
    let bad = unsafe {
        zw::ZwGetNextProcess(
            Handle::NULL,
            PROCESS_QUERY_LIMITED_INFORMATION,
            OBJ_KERNEL_HANDLE,
            2,
            &raw mut before,
        )
    };
    // SAFETY: kernel-mode `ZwGetNextProcess` writing to a local.
    let fwd = unsafe {
        zw::ZwGetNextProcess(
            Handle::NULL,
            PROCESS_QUERY_LIMITED_INFORMATION,
            OBJ_KERNEL_HANDLE,
            0,
            &raw mut first,
        )
    };
    if bad != STATUS_INVALID_PARAMETER {
        return Err("ZwGetNextProcess accepted an unknown flag");
    }
    if fwd != STATUS_SUCCESS || first.is_null() {
        return Err("ZwGetNextProcess found no first process");
    }
    // SAFETY: kernel-mode `ZwGetNextProcess` with the handle opened above.
    let back = unsafe {
        zw::ZwGetNextProcess(
            first,
            PROCESS_QUERY_LIMITED_INFORMATION,
            OBJ_KERNEL_HANDLE,
            1,
            &raw mut before,
        )
    };
    // SAFETY: a kernel-internal look-up of the kernel handle opened above.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    let first_pid =
        handle::lookup::<crate::process::process::Process, handle::NoAccess>(first, &rq)
            .ok()
            .map(|p| p.pid());
    let _ = zw::ZwClose(first);
    if back != STATUS_NO_MORE_ENTRIES {
        return Err("ZwGetNextProcess walked back past the first process");
    }
    if first_pid != Some(4) {
        return Err("the first process is not System");
    }
    Ok(())
}

/// `PsGetJobServerSilo`, called through the export as a driver calls it:
/// it takes the job and where to put the silo, and answers with a status.
/// No job is refused, with nothing written; so is an object that is not
/// a job.
fn job_server_silo() -> Result<(), &'static str> {
    use nk_ntabi::status::{STATUS_INVALID_PARAMETER, STATUS_OBJECT_TYPE_MISMATCH};
    type GetJobServerSilo = unsafe extern "C" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> nk_ntabi::status::NTSTATUS;
    let export = crate::export::resolve(b"ntoskrnl.exe", b"PsGetJobServerSilo")
        .ok_or("PsGetJobServerSilo is not exported")?;
    // SAFETY: the export's address, with the parameters ntddk.h gives it.
    let get = unsafe { core::mem::transmute::<u64, GetJobServerSilo>(export) };
    let untouched = core::ptr::dangling_mut::<core::ffi::c_void>();
    let mut silo = untouched;
    // SAFETY: no job, and a pointer to this stack.
    if unsafe { get(core::ptr::null_mut(), &raw mut silo) } != STATUS_INVALID_PARAMETER
        || silo != untouched
    {
        return Err("no job was taken for a job, or the caller's pointer was written");
    }
    let process = crate::process::process::system().cast();
    // SAFETY: the System process, a live object that is not a job.
    if unsafe { get(process, &raw mut silo) } != STATUS_OBJECT_TYPE_MISMATCH || silo != untouched {
        return Err("a process was taken for a job");
    }
    Ok(())
}
