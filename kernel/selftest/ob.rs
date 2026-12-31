//! Tests of reference-counted objects and kernel handles.

use crate::lib::bootinfo::BootInfo;
use crate::object::{handle, object};
use crate::test::{Group, Report};

pub(super) static GROUP: Group = Group {
    names: &[
        "ob.memory-events",
        "ob.types",
        "ob.type-rights",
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
        "ob.wait-handles.parameters",
        "ob.wait-handles.any",
        "ob.wait-handles.all",
        "ob.wait-handles.abandoned",
        "ob.wait-handles.narrow",
        "ob.wait-handles.types",
        "ob.query-object",
        "ob.valid-access",
        "ob.private-namespace",
        "ob.private-namespace.deferred",
        "ob.close-pseudo",
        "ob.set-information",
        "ob.audit-on-close",
        "ob.symlinks-and-attributes",
        "ob.shadow-directories",
        "ob.dos-devices",
        "ob.creation",
        "ob.keyed-event",
        "ob.debug-object",
        "ob.registry-transaction",
        "ob.wait-handles.stateless",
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
        let sd = crate::lib::security::sddl::parse(sddl).map_err(|_| "the SDDL does not parse")?;
        let parts = crate::lib::security::parse_relative(&sd).ok_or("no descriptor")?;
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
        let dacl = crate::lib::security::parse_relative(&sd).and_then(|p| p.dacl());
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
    r.check("ob.type-rights", object::type_rights_test);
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
    r.check("ob.wait-handles.parameters", wait_handles::parameters);
    r.check("ob.wait-handles.any", wait_handles::any);
    r.check("ob.wait-handles.all", wait_handles::all);
    r.check("ob.wait-handles.abandoned", wait_handles::abandoned);
    r.check("ob.wait-handles.narrow", wait_handles::narrow);
    r.check("ob.wait-handles.types", wait_handles::types);
    r.check("ob.query-object", query::object);
    r.check("ob.valid-access", valid_access::handles);
    r.check("ob.private-namespace", private_namespace::services);
    r.check(
        "ob.private-namespace.deferred",
        private_namespace::closed_under_a_lock,
    );
    r.check("ob.close-pseudo", handle_services::close_pseudo);
    r.check("ob.set-information", handle_services::set_information);
    r.check("ob.audit-on-close", handle_services::audit_on_close);
    r.check(
        "ob.symlinks-and-attributes",
        symlinks_and_attributes::services,
    );
    r.check(
        "ob.shadow-directories",
        super::dos_devices::shadow_directories,
    );
    r.check("ob.dos-devices", super::dos_devices::device_maps);
    r.check("ob.creation", crate::object::creation_test);
    r.check("ob.keyed-event", super::waits::keyed_event);
    r.check("ob.debug-object", super::waits::debug_object);
    r.check(
        "ob.registry-transaction",
        super::waits::registry_transaction,
    );
    r.check("ob.wait-handles.stateless", super::waits::stateless);
}

/// Regression test, and
/// 1. Per-file-object context (`FsRtlInsertPerFileObjectContext`) and
///    `IoGetTransactionParameterBlock` remain intact during `IRP_MJ_CLOSE`
///    and can be removed by the driver in its close handler.
/// 2. `DeviceObjectHint` routes `IRP_MJ_CREATE` directly to the hinted lower
///    device, bypassing an attached upper filter, and rejects a device
///    not on the target stack with `STATUS_INVALID_DEVICE_OBJECT_PARAMETER`.
fn file_ext_test() -> Result<(), &'static str> {
    use crate::fsrtl::exports::{FsRtlInsertPerFileObjectContext, FsRtlRemovePerFileObjectContext};
    use crate::io::file;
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
            crate::io::exports::IofCompleteRequest(req, 0);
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
            crate::io::exports::IofCallDriver(lower, req)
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

        if crate::io::exports::IoCreateDevice(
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

        if crate::io::exports::IoCreateDevice(
            upper_drv,
            size_of::<*mut DEVICE_OBJECT>() as u32,
            core::ptr::null_mut(),
            0x22,
            0,
            0,
            &raw mut upper_dev,
        ) != STATUS_SUCCESS
        {
            crate::io::exports::IoDeleteDevice(lower_dev);
            return Err("IoCreateDevice(upper) failed");
        }
        let attached = crate::io::exports::IoAttachDeviceToDeviceStack(upper_dev, lower_dev);
        (*upper_dev)
            .DeviceExtension
            .cast::<*mut DEVICE_OBJECT>()
            .write(attached);
        (*upper_dev)
            .Flags
            .fetch_and(!DO_DEVICE_INITIALIZING, Ordering::AcqRel);

        if crate::io::exports::IoCreateDevice(
            lower_drv,
            0,
            core::ptr::null_mut(),
            0x22,
            0,
            0,
            &raw mut stray_dev,
        ) != STATUS_SUCCESS
        {
            crate::io::exports::IoDetachDevice(lower_dev);
            crate::io::exports::IoDeleteDevice(upper_dev);
            crate::io::exports::IoDeleteDevice(lower_dev);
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
            crate::io::exports::IoDetachDevice(lower_dev);
            crate::io::exports::IoDeleteDevice(upper_dev);
            crate::io::exports::IoDeleteDevice(stray_dev);
            crate::io::exports::IoDeleteDevice(lower_dev);
        }

        if bad != Err(nk_ntabi::nt_err!(STATUS_INVALID_DEVICE_OBJECT_PARAMETER)) {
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
        crate::process::exports::PsEstablishWin32Callouts(test_win32_callout as *const c_void);
        object::ObRef::adopt(raw)
    };
    let res = handle::PendingHandle::reserve_untyped(
        &obj,
        0,
        crate::lib::object::handles::Attributes::default(),
        true,
    );
    drop(obj);
    crate::process::win32::clear_for_test();
    if res.err().map(nk_ntabi::status::NtError::as_raw) != Some(STATUS_ACCESS_DENIED) {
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
                let st = crate::object::exports::ObReferenceObjectByHandle(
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

/// `PsGetJobServerSilo` and `PsGetJobSilo`, called through the exports as
/// a driver calls them, against what the pinned Windows kernel answers
/// for a job that is in no silo, the only kind NK has: its server silo
/// is the host's (null, success), and it has no silo of its own
/// (`STATUS_JOB_NO_CONTAINER`, nothing written). No job is refused by
/// both; `PsGetJobServerSilo` clears the caller's pointer as it does.
fn job_server_silo() -> Result<(), &'static str> {
    use nk_ntabi::status::{
        NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_JOB_NO_CONTAINER, STATUS_SUCCESS,
    };
    type GetSilo =
        unsafe extern "C" fn(*mut core::ffi::c_void, *mut *mut core::ffi::c_void) -> NTSTATUS;
    let export = |name: &[u8]| -> Result<GetSilo, &'static str> {
        let address = crate::export::resolve(b"ntoskrnl.exe", name)
            .ok_or("a silo routine is not exported")?;
        // SAFETY: the export's address, with the parameters ntddk.h gives it.
        Ok(unsafe { core::mem::transmute::<u64, GetSilo>(address) })
    };
    let server_silo = export(b"PsGetJobServerSilo")?;
    let own_silo = export(b"PsGetJobSilo")?;
    let untouched = core::ptr::dangling_mut::<core::ffi::c_void>();

    let mut silo = untouched;
    // SAFETY: no job, and a pointer to this stack.
    if unsafe { server_silo(core::ptr::null_mut(), &raw mut silo) } != STATUS_INVALID_PARAMETER
        || !silo.is_null()
    {
        return Err("PsGetJobServerSilo: no job was taken for a job, or the pointer was left");
    }
    silo = untouched;
    // SAFETY: as above.
    if unsafe { own_silo(core::ptr::null_mut(), &raw mut silo) } != STATUS_INVALID_PARAMETER
        || silo != untouched
    {
        return Err("PsGetJobSilo: no job was taken for a job, or the pointer was written");
    }

    let mut handle = nk_ntabi::ob::Handle::NULL;
    // SAFETY: the handle goes to this stack; a job with no name.
    if unsafe {
        crate::syscall::nt::NtCreateJobObject(&raw mut handle, 0x1F_001F, core::ptr::null())
    } != STATUS_SUCCESS
    {
        return Err("NtCreateJobObject failed");
    }
    let job = handle::reference(handle.as_u64(), Some(&object::JOB_TYPE));
    handle::close(handle.as_u64());
    let job = job.map_err(|_| "the job's handle does not name it")?;
    let job_body = core::ptr::without_provenance_mut::<core::ffi::c_void>(job.addr());
    // SAFETY: a live job, held by `job`, and a pointer to this stack.
    if unsafe { server_silo(job_body, &raw mut silo) } != STATUS_SUCCESS || !silo.is_null() {
        return Err("PsGetJobServerSilo: a job in no silo is not in the host's server silo");
    }
    silo = untouched;
    // SAFETY: as above.
    if unsafe { own_silo(job_body, &raw mut silo) } != STATUS_JOB_NO_CONTAINER || silo != untouched
    {
        return Err("PsGetJobSilo: a job in no silo was given one");
    }
    Ok(())
}

/// `NtWaitForMultipleObjects` against what Windows 10 19045 answers, each
/// status measured from user mode on the test oracle. The dispatcher
/// under it is proved by the `wait.*` tests and by `oracle.nkc-waitn`;
/// this is the layer that turns handles into objects.
mod wait_handles {
    use super::{handle, object};
    use crate::syscall::nt::{
        NtClose, NtCreateEvent, NtCreateMutant, NtCreateSemaphore, NtDuplicateObject,
        NtReleaseMutant, NtWaitForMultipleObjects, NtWaitForMultipleObjects32,
        NtWaitForSingleObject,
    };
    use alloc::vec::Vec;
    use core::ptr::{null, null_mut};
    use nk_ntabi::ob::Handle;
    use nk_ntabi::status::{
        NTSTATUS, STATUS_ABANDONED_WAIT_0, STATUS_ACCESS_DENIED, STATUS_ACCESS_VIOLATION,
        STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER_1, STATUS_INVALID_PARAMETER_3,
        STATUS_INVALID_PARAMETER_MIX, STATUS_MUTANT_NOT_OWNED, STATUS_SUCCESS, STATUS_TIMEOUT,
    };

    const ALL: u32 = 0;
    const ANY: u32 = 1;
    static NO_WAIT: i64 = 0;
    /// Two seconds: long enough for a thread that has ended to be gone.
    const SOON: i64 = -20_000_000;
    /// A handle value that names nothing.
    const NOTHING: Handle = Handle::from_u64(0x7_7774);
    const CURRENT_PROCESS: Handle = Handle::from_u64(u64::MAX);
    const CURRENT_THREAD: Handle = Handle::from_u64(u64::MAX - 1);

    /// The handles a test made, closed when it ends.
    struct Made(Vec<Handle>);

    impl Drop for Made {
        fn drop(&mut self) {
            for &handle in &self.0 {
                let _ = NtClose(handle);
            }
        }
    }

    impl Made {
        fn keep(&mut self, handle: Handle) -> Handle {
            self.0.push(handle);
            handle
        }

        fn event(&mut self, manual: bool, set: bool) -> Handle {
            let mut handle = Handle::NULL;
            // SAFETY: the handle is written to this stack.
            let _ = unsafe {
                NtCreateEvent(
                    &raw mut handle,
                    0x001F_0003,
                    null(),
                    u32::from(!manual),
                    u8::from(set),
                )
            };
            self.keep(handle)
        }

        fn semaphore(&mut self, count: i32) -> Handle {
            let mut handle = Handle::NULL;
            // SAFETY: the handle is written to this stack.
            let _ = unsafe { NtCreateSemaphore(&raw mut handle, 0x001F_0003, null(), count, 10) };
            self.keep(handle)
        }

        fn mutant(&mut self, owned: bool) -> Handle {
            let mut handle = Handle::NULL;
            // SAFETY: the handle is written to this stack.
            let _ =
                unsafe { NtCreateMutant(&raw mut handle, 0x001F_0001, null(), u8::from(owned)) };
            self.keep(handle)
        }

        /// A second handle to `handle`'s object, with the same access.
        fn duplicate(&mut self, handle: Handle) -> Handle {
            const DUPLICATE_SAME_ACCESS: u32 = 2;
            let mut second = Handle::NULL;
            // SAFETY: the handle is written to this stack.
            let _ = unsafe {
                NtDuplicateObject(
                    CURRENT_PROCESS,
                    handle,
                    CURRENT_PROCESS,
                    &raw mut second,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            self.keep(second)
        }

        /// A notification event behind a handle that user mode may use
        /// and that grants `access`.
        fn user_event(&mut self, set: bool, access: u32) -> Result<Handle, &'static str> {
            let event = object::create(&object::EVENT_TYPE, size_of::<nk_ntabi::ke::KEVENT>())
                .ok_or("no event")?;
            // SAFETY: `event` is a newly created `KEVENT`.
            unsafe {
                crate::kcore::wait::init_event_raw(
                    event.cast(),
                    crate::kcore::EventKind::Notification,
                    set,
                );
            }
            // SAFETY: `event` is a live `KEVENT` object.
            let opened = unsafe {
                handle::open_with(
                    event,
                    access,
                    crate::lib::object::handles::Attributes::default(),
                    false,
                )
            };
            // SAFETY: the handle has its own reference; this drops the creator's.
            unsafe { object::dereference(event) };
            let opened = opened.map_err(|_| "no handle to an event")?;
            Ok(self.keep(Handle::from_u64(opened)))
        }
    }

    fn one(handle: Handle) -> NTSTATUS {
        // SAFETY: the time limit is a constant.
        unsafe { NtWaitForSingleObject(handle, 0, &raw const NO_WAIT) }
    }

    fn several_until(handles: &[Handle], wait_type: u32, limit: &i64) -> NTSTATUS {
        // SAFETY: the handles and the time limit are the caller's.
        unsafe {
            NtWaitForMultipleObjects(
                handles.len() as u32,
                handles.as_ptr().cast(),
                wait_type,
                0,
                core::ptr::from_ref(limit),
            )
        }
    }

    fn several(handles: &[Handle], wait_type: u32) -> NTSTATUS {
        several_until(handles, wait_type, &NO_WAIT)
    }

    /// `count` of `handles`, which may be more or fewer than there are.
    fn counted(count: u32, handles: *const Handle, wait_type: u32) -> NTSTATUS {
        // SAFETY: every caller passes a count the service must refuse, a
        // null array it must refuse, or an array that long.
        unsafe { NtWaitForMultipleObjects(count, handles.cast(), wait_type, 0, &raw const NO_WAIT) }
    }

    /// The wait `ObWaitForMultipleObjects` makes for a driver that
    /// passes a user-mode caller's handles on.
    fn for_user_mode(handles: &[Handle], wait_type: u32) -> NTSTATUS {
        const USER_MODE: i8 = 1;
        // SAFETY: the handles are the caller's; the time limit is a constant.
        unsafe {
            crate::object::exports::ObWaitForMultipleObjects(
                handles.len() as u32,
                handles.as_ptr(),
                USER_MODE,
                wait_type,
                USER_MODE,
                0,
                &raw const NO_WAIT,
            )
        }
    }

    fn release(mutant: Handle) -> NTSTATUS {
        // SAFETY: the previous count is not asked for.
        unsafe { NtReleaseMutant(mutant, null_mut()) }
    }

    fn expect(what: &'static str, got: NTSTATUS, want: NTSTATUS) -> Result<(), &'static str> {
        if got == want { Ok(()) } else { Err(what) }
    }

    /// The count, the kind of wait and the handles are judged in that
    /// order, each with its own status; the handles in the order given.
    pub(super) fn parameters() -> Result<(), &'static str> {
        let mut made = Made(Vec::new());
        let set = made.event(true, true);
        let many: Vec<Handle> = (0..65).map(|_| made.event(true, false)).collect();
        let p = [set].as_ptr();
        expect("count 0", counted(0, p, ANY), STATUS_INVALID_PARAMETER_1)?;
        expect(
            "count 0, no array",
            counted(0, null(), ANY),
            STATUS_INVALID_PARAMETER_1,
        )?;
        expect(
            "count 65, any",
            counted(65, many.as_ptr(), ANY),
            STATUS_INVALID_PARAMETER_1,
        )?;
        expect(
            "count 65, all",
            counted(65, many.as_ptr(), ALL),
            STATUS_INVALID_PARAMETER_1,
        )?;
        expect("count 64, any", several(&many[..64], ANY), STATUS_TIMEOUT)?;
        expect("count 64, all", several(&many[..64], ALL), STATUS_TIMEOUT)?;
        expect("kind 2", counted(1, p, 2), STATUS_INVALID_PARAMETER_3)?;
        expect("kind 3", counted(1, p, 3), STATUS_INVALID_PARAMETER_3)?;
        expect(
            "kind -1",
            counted(1, p, u32::MAX),
            STATUS_INVALID_PARAMETER_3,
        )?;
        expect(
            "kind 2, count 0",
            counted(0, p, 2),
            STATUS_INVALID_PARAMETER_1,
        )?;
        expect(
            "kind 2, count 65",
            counted(65, many.as_ptr(), 2),
            STATUS_INVALID_PARAMETER_1,
        )?;
        expect(
            "kind 2, no such handle",
            several(&[NOTHING], 2),
            STATUS_INVALID_PARAMETER_3,
        )?;
        expect("no array", counted(1, null(), ANY), STATUS_ACCESS_VIOLATION)?;
        expect(
            "no such handle, any",
            several(&[set, NOTHING], ANY),
            STATUS_INVALID_HANDLE,
        )?;
        expect(
            "no such handle, all",
            several(&[set, NOTHING], ALL),
            STATUS_INVALID_HANDLE,
        )?;
        expect(
            "null handle",
            several(&[set, Handle::NULL], ANY),
            STATUS_INVALID_HANDLE,
        )?;
        // What a handle grants is asked of user mode only, so these go
        // the way a driver waits on a user-mode caller's handles, with
        // handles user mode may use.
        let set = made.user_event(true, 0x001F_0003)?;
        let clear = made.user_event(false, 0x001F_0003)?;
        let without_synchronize = made.user_event(true, 0x0002)?;
        expect(
            "no SYNCHRONIZE, any",
            for_user_mode(&[set, without_synchronize], ANY),
            STATUS_ACCESS_DENIED,
        )?;
        expect(
            "no SYNCHRONIZE, all",
            for_user_mode(&[set, without_synchronize], ALL),
            STATUS_ACCESS_DENIED,
        )?;
        expect(
            "no SYNCHRONIZE, then no such handle",
            for_user_mode(&[without_synchronize, NOTHING], ANY),
            STATUS_ACCESS_DENIED,
        )?;
        expect(
            "no such handle, then no SYNCHRONIZE",
            for_user_mode(&[NOTHING, without_synchronize], ANY),
            STATUS_INVALID_HANDLE,
        )?;
        expect(
            "user mode, with SYNCHRONIZE",
            for_user_mode(&[clear, set], ANY),
            1,
        )?;
        // The handles that stand for the caller's own process and thread
        // are taken by a wait on one handle and by no wait on several.
        expect("the process, alone", one(CURRENT_PROCESS), STATUS_TIMEOUT)?;
        expect("the thread, alone", one(CURRENT_THREAD), STATUS_TIMEOUT)?;
        expect(
            "the process",
            several(&[CURRENT_PROCESS], ANY),
            STATUS_INVALID_HANDLE,
        )?;
        expect(
            "the thread",
            several(&[CURRENT_THREAD], ANY),
            STATUS_INVALID_HANDLE,
        )?;
        expect(
            "the process and an event, any",
            several(&[CURRENT_PROCESS, set], ANY),
            STATUS_INVALID_HANDLE,
        )?;
        expect(
            "the process and an event, all",
            several(&[CURRENT_PROCESS, set], ALL),
            STATUS_INVALID_HANDLE,
        )?;
        // Time limits: a system time long past, and none.
        expect(
            "a time long past",
            several_until(&[clear], ANY, &1),
            STATUS_TIMEOUT,
        )?;
        expect(
            "a time long past, set",
            several_until(&[set], ANY, &1),
            STATUS_SUCCESS,
        )?;
        // SAFETY: one handle on this stack and no time limit; the event is set.
        let unlimited =
            unsafe { NtWaitForMultipleObjects(1, [set].as_ptr().cast(), ANY, 0, null()) };
        expect("no time limit, set", unlimited, STATUS_SUCCESS)
    }

    /// A wait for any reports the first handle whose object is signaled
    /// and takes that object only.
    pub(super) fn any() -> Result<(), &'static str> {
        let mut made = Made(Vec::new());
        let set = made.event(true, true);
        let clear = made.event(true, false);
        let many: Vec<Handle> = (0..64).map(|i| made.event(true, i == 63)).collect();
        expect("the last of 64", several(&many, ANY), 63)?;
        let (a, b, c) = (
            made.event(false, false),
            made.event(false, true),
            made.event(false, true),
        );
        expect("[clear, set, set]", several(&[a, b, c], ANY), 1)?;
        expect("the one reported was taken", one(b), STATUS_TIMEOUT)?;
        expect("the later one was not", one(c), STATUS_SUCCESS)?;
        let twice = made.event(false, true);
        expect("one handle twice", several(&[twice, twice], ANY), 0)?;
        expect("taken once", one(twice), STATUS_TIMEOUT)?;
        let second = made.duplicate(set);
        expect("two handles, one object", several(&[set, second], ANY), 0)?;
        let left = made.event(false, true);
        expect("[manual, auto]", several(&[set, left], ANY), 0)?;
        expect("the auto one left", one(left), STATUS_SUCCESS)?;
        let two = made.semaphore(2);
        expect("a semaphore of two, once", several(&[clear, two], ANY), 1)?;
        expect("a semaphore of two, twice", several(&[clear, two], ANY), 1)?;
        expect(
            "a semaphore of two, no more",
            several(&[clear, two], ANY),
            STATUS_TIMEOUT,
        )?;
        let mine = made.mutant(true);
        expect("a mutant the caller owns", several(&[clear, mine], ANY), 1)?;
        expect("released once", release(mine), STATUS_SUCCESS)?;
        expect("released twice", release(mine), STATUS_SUCCESS)?;
        expect("released no more", release(mine), STATUS_MUTANT_NOT_OWNED)
    }

    /// A wait for all takes every object or none, and refuses to be given
    /// one object twice, by one handle or two, once every handle has been
    /// found to name an object.
    pub(super) fn all() -> Result<(), &'static str> {
        let mut made = Made(Vec::new());
        let set = made.event(true, true);
        let clear = made.event(true, false);
        let (f, g) = (made.event(false, true), made.event(false, false));
        expect("[set, clear]", several(&[f, g], ALL), STATUS_TIMEOUT)?;
        expect("the set one was left", one(f), STATUS_SUCCESS)?;
        let (h, i) = (made.event(false, true), made.event(false, true));
        expect("[set, set]", several(&[h, i], ALL), STATUS_SUCCESS)?;
        expect("the first was taken", one(h), STATUS_TIMEOUT)?;
        expect("the second was taken", one(i), STATUS_TIMEOUT)?;
        expect("[set]", several(&[set], ALL), STATUS_SUCCESS)?;
        expect("[clear]", several(&[clear], ALL), STATUS_TIMEOUT)?;
        let second = made.duplicate(set);
        let mix = STATUS_INVALID_PARAMETER_MIX;
        expect("one handle twice", several(&[set, set], ALL), mix)?;
        expect("one clear handle twice", several(&[clear, clear], ALL), mix)?;
        expect("two handles, one object", several(&[set, second], ALL), mix)?;
        expect("the same, apart", several(&[set, clear, second], ALL), mix)?;
        expect(
            "one handle twice, then no such handle",
            several(&[set, set, NOTHING], ALL),
            STATUS_INVALID_HANDLE,
        )?;
        expect(
            "no such handle, then one handle twice",
            several(&[NOTHING, set, set], ALL),
            STATUS_INVALID_HANDLE,
        )?;
        let (unit, with_unit) = (made.semaphore(1), made.event(false, true));
        expect(
            "[semaphore of one, set]",
            several(&[unit, with_unit], ALL),
            STATUS_SUCCESS,
        )?;
        expect("the semaphore's unit was taken", one(unit), STATUS_TIMEOUT)?;
        let (empty, with_empty) = (made.semaphore(0), made.event(false, true));
        expect(
            "[empty semaphore, set]",
            several(&[empty, with_empty], ALL),
            STATUS_TIMEOUT,
        )?;
        expect("the event was left", one(with_empty), STATUS_SUCCESS)
    }

    /// # Safety
    /// A system thread's start routine; `context` is a mutant's handle.
    unsafe extern "C" fn take_and_end(context: *mut core::ffi::c_void) {
        // SAFETY: no time limit is given.
        let _ = unsafe { NtWaitForSingleObject(Handle::from_raw(context), 0, null()) };
    }

    /// A mutant whose owner, a thread, has ended holding it.
    fn left_behind(made: &mut Made) -> Result<Handle, &'static str> {
        let mutant = made.mutant(false);
        let mut thread = null_mut();
        // SAFETY: the handle is written to this stack; the routine takes
        // a mutant's handle, which stays open until the test ends.
        let status = unsafe {
            crate::process::exports::PsCreateSystemThread(
                &raw mut thread,
                0x001F_FFFF,
                null_mut(),
                null_mut(),
                null_mut(),
                Some(take_and_end),
                mutant.as_raw(),
            )
        };
        if status != STATUS_SUCCESS {
            return Err("no thread to abandon a mutant");
        }
        let thread = Handle::from_raw(thread);
        // SAFETY: no time limit is given.
        let ended = unsafe { NtWaitForSingleObject(thread, 0, null()) };
        let _ = NtClose(thread);
        expect("the owner did not end", ended, STATUS_SUCCESS)?;
        Ok(mutant)
    }

    /// An abandoned mutant is taken like a free one and says so: at its
    /// place in a wait for any, as the whole status of a wait for all.
    pub(super) fn abandoned() -> Result<(), &'static str> {
        let abandoned = STATUS_ABANDONED_WAIT_0;
        let mut made = Made(Vec::new());
        let set = made.event(true, true);
        let clear = made.event(true, false);
        let first = left_behind(&mut made)?;
        expect(
            "[clear, abandoned], any",
            several_until(&[clear, first], ANY, &SOON),
            abandoned + 1,
        )?;
        expect("it is the caller's now", release(first), STATUS_SUCCESS)?;
        expect(
            "taken again, it is not abandoned",
            several(&[clear, first], ANY),
            1,
        )?;
        let _ = release(first);
        let second = left_behind(&mut made)?;
        expect(
            "[set, abandoned], all",
            several_until(&[set, second], ALL, &SOON),
            abandoned,
        )?;
        expect("released", release(second), STATUS_SUCCESS)?;
        let third = left_behind(&mut made)?;
        expect(
            "[abandoned, clear], all",
            several_until(&[third, clear], ALL, &-1_000_000),
            STATUS_TIMEOUT,
        )?;
        expect(
            "still abandoned for the next",
            several_until(&[third], ANY, &SOON),
            abandoned,
        )?;
        let _ = release(third);
        let (fourth, fifth) = (left_behind(&mut made)?, left_behind(&mut made)?);
        expect(
            "[abandoned, abandoned], any",
            several_until(&[fourth, fifth], ANY, &SOON),
            abandoned,
        )?;
        expect(
            "[owned, abandoned], all",
            several_until(&[fourth, fifth], ALL, &SOON),
            abandoned,
        )?;
        let _ = (release(fourth), release(fourth), release(fifth));
        Ok(())
    }

    /// `NtWaitForMultipleObjects32` on `count` of `handles`, each 32 bits.
    fn narrow_wait(count: u32, handles: *const i32, wait_type: u32) -> NTSTATUS {
        // SAFETY: every caller passes a count the service must refuse, a
        // null array it must refuse, or an array that long.
        unsafe {
            NtWaitForMultipleObjects32(count, handles.cast(), wait_type, 0, &raw const NO_WAIT)
        }
    }

    /// The form of the wait for a caller with 32-bit handles differs in
    /// the width of the array's entries and in nothing else.
    pub(super) fn narrow() -> Result<(), &'static str> {
        let mut made = Made(Vec::new());
        let low = |handle: Handle| handle.as_u64() as i32;
        let set = made.event(true, true);
        let clear = made.event(true, false);
        let (a, b, c) = (
            made.event(false, false),
            made.event(false, true),
            made.event(false, true),
        );
        let three = [low(a), low(b), low(c)];
        expect("[clear, set, set]", narrow_wait(3, three.as_ptr(), ANY), 1)?;
        expect("the one reported was taken", one(b), STATUS_TIMEOUT)?;
        expect(
            "[set], all",
            narrow_wait(1, [low(c)].as_ptr(), ALL),
            STATUS_SUCCESS,
        )?;
        expect("it was taken", one(c), STATUS_TIMEOUT)?;
        // Two 64-bit handles read as four 32-bit ones: the second is 0.
        let wide = [clear, set];
        expect(
            "64-bit handles",
            narrow_wait(2, wide.as_ptr().cast(), ANY),
            STATUS_INVALID_HANDLE,
        )?;
        let many = [low(clear); 65];
        let p = [low(set)].as_ptr();
        expect(
            "count 0",
            narrow_wait(0, p, ANY),
            STATUS_INVALID_PARAMETER_1,
        )?;
        expect(
            "count 65",
            narrow_wait(65, many.as_ptr(), ANY),
            STATUS_INVALID_PARAMETER_1,
        )?;
        expect(
            "count 64",
            narrow_wait(64, many.as_ptr(), ANY),
            STATUS_TIMEOUT,
        )?;
        expect("kind 2", narrow_wait(1, p, 2), STATUS_INVALID_PARAMETER_3)?;
        expect(
            "no array",
            narrow_wait(1, null(), ANY),
            STATUS_ACCESS_VIOLATION,
        )?;
        expect(
            "no such handle",
            narrow_wait(1, [low(NOTHING)].as_ptr(), ANY),
            STATUS_INVALID_HANDLE,
        )?;
        expect(
            "the process",
            narrow_wait(1, [-1].as_ptr(), ANY),
            STATUS_INVALID_HANDLE,
        )?;
        expect(
            "the process and an event",
            narrow_wait(2, [-1, low(set)].as_ptr(), ANY),
            STATUS_INVALID_HANDLE,
        )?;
        expect(
            "one handle twice, all",
            narrow_wait(2, [low(set), low(set)].as_ptr(), ALL),
            STATUS_INVALID_PARAMETER_MIX,
        )
    }

    /// Objects with no wait state of their own (a section, a wait
    /// completion packet) are waited on through one event all such types
    /// share, which is always signaled: the wait is satisfied at once, and
    /// two of them in a wait for all are one object twice. A transaction
    /// is signaled from its outcome on, and stays so.
    pub(super) fn types() -> Result<(), &'static str> {
        use crate::syscall::nt::{
            NtCommitTransaction, NtCreateSection, NtCreateTransaction,
            NtCreateWaitCompletionPacket, NtRollbackTransaction,
        };
        let mut made = Made(Vec::new());
        let set = made.event(true, true);
        let clear = made.event(true, false);
        let mut section = || {
            const PAGE_READWRITE: u32 = 4;
            const SEC_COMMIT: u32 = 0x0800_0000;
            let (mut handle, size) = (Handle::NULL, 4096i64);
            // SAFETY: the handle and the size are on this stack.
            let _ = unsafe {
                NtCreateSection(
                    &raw mut handle,
                    0x001F_001F,
                    null(),
                    &raw const size,
                    PAGE_READWRITE,
                    SEC_COMMIT,
                    Handle::NULL,
                )
            };
            made.keep(handle)
        };
        let (first, second) = (section(), section());
        let mut packet = Handle::NULL;
        // SAFETY: the handle is written to this stack.
        let _ = unsafe { NtCreateWaitCompletionPacket(&raw mut packet, 0x001F_0001, null()) };
        let packet = made.keep(packet);
        let mix = STATUS_INVALID_PARAMETER_MIX;
        expect("a section", one(first), STATUS_SUCCESS)?;
        expect("a section, again", one(first), STATUS_SUCCESS)?;
        expect("a wait packet", one(packet), STATUS_SUCCESS)?;
        expect(
            "[clear, section, section], any",
            several(&[clear, first, second], ANY),
            1,
        )?;
        expect("[section, set], any", several(&[first, set], ANY), 0)?;
        expect(
            "[set, section], all",
            several(&[set, first], ALL),
            STATUS_SUCCESS,
        )?;
        expect(
            "[section, clear], all",
            several(&[first, clear], ALL),
            STATUS_TIMEOUT,
        )?;
        expect(
            "[section, section], all",
            several(&[first, second], ALL),
            mix,
        )?;
        expect(
            "[section, packet], all",
            several(&[first, packet], ALL),
            mix,
        )?;
        expect(
            "[section, packet, set], all",
            several(&[first, packet, set], ALL),
            mix,
        )?;
        // A token, a registry key and a memory partition have no wait
        // state either, and Windows waits on them the same way.
        let mut token = Handle::NULL;
        // SAFETY: the handle is written to this stack.
        let _ = unsafe {
            crate::syscall::nt::NtOpenProcessToken(
                Handle::from_u64(u64::MAX),
                0x0010_0008,
                &raw mut token,
            )
        };
        let token = made.keep(token);
        let machine: Vec<u16> = "\\Registry\\Machine".encode_utf16().collect();
        let name = nk_ntabi::io::UNICODE_STRING {
            Length: (machine.len() * 2) as u16,
            MaximumLength: (machine.len() * 2) as u16,
            Buffer: machine.as_ptr().cast_mut(),
        };
        let attributes = nk_ntabi::ob::OBJECT_ATTRIBUTES {
            Length: size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: &raw const name,
            Attributes: 0x40,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        };
        let mut key = Handle::NULL;
        // SAFETY: the handle is written to this stack; the attributes and
        // the name they point to live until the call returns.
        let _ = unsafe {
            crate::syscall::nt::NtOpenKey(&raw mut key, 0x0012_0019, &raw const attributes)
        };
        let key = made.keep(key);
        let mut partition = Handle::NULL;
        // SAFETY: the handle is written to this stack.
        let _ =
            unsafe { crate::syscall::nt::NtOpenPartition(&raw mut partition, 0x001F_0003, null()) };
        let partition = made.keep(partition);
        for other in [token, key, partition] {
            expect("a token, a key or a partition", one(other), STATUS_SUCCESS)?;
            expect(
                "[clear, token/key/partition], any",
                several(&[clear, other], ANY),
                1,
            )?;
            expect(
                "[token/key/partition, set], all",
                several(&[other, set], ALL),
                STATUS_SUCCESS,
            )?;
            expect(
                "[token/key/partition, section], all",
                several(&[other, first], ALL),
                mix,
            )?;
        }
        let mut transaction = || {
            let mut handle = Handle::NULL;
            // SAFETY: the handle is written to this stack; nothing else is given.
            let _ = unsafe {
                NtCreateTransaction(
                    &raw mut handle,
                    0x001F_003F,
                    null(),
                    null(),
                    Handle::NULL,
                    0,
                    0,
                    0,
                    null(),
                    null(),
                )
            };
            made.keep(handle)
        };
        let (committed, rolled_back) = (transaction(), transaction());
        expect("a new transaction", one(committed), STATUS_TIMEOUT)?;
        expect("commit", NtCommitTransaction(committed, 1), STATUS_SUCCESS)?;
        expect("a committed transaction", one(committed), STATUS_SUCCESS)?;
        expect(
            "a committed transaction, again",
            one(committed),
            STATUS_SUCCESS,
        )?;
        expect(
            "roll back",
            NtRollbackTransaction(rolled_back, 1),
            STATUS_SUCCESS,
        )?;
        expect(
            "a transaction rolled back",
            one(rolled_back),
            STATUS_SUCCESS,
        )?;
        expect(
            "[committed, rolled back], all",
            several(&[committed, rolled_back], ALL),
            STATUS_SUCCESS,
        )
    }
}

/// `NtQueryObject` against what Windows 10 19045 answers, each length,
/// status and field measured on the test oracle from user mode. The
/// handles here are kernel handles, which the service looks up the same
/// way; the bytes it writes are `crate::lib::object::query`'s, whose host tests
/// hold the layout.
mod query {
    use super::object;
    use crate::syscall::nt::{NtClose, NtCreateEvent, NtQueryObject, NtSetInformationObject};
    use core::ffi::c_void;
    use core::ptr::null;
    use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
    use nk_ntabi::status::{
        NTSTATUS, STATUS_ACCESS_VIOLATION, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE,
        STATUS_INVALID_INFO_CLASS, STATUS_SUCCESS,
    };

    const BASIC: u32 = 0;
    const NAME: u32 = 1;
    const TYPE: u32 = 2;
    const TYPES: u32 = 3;
    const FLAGS: u32 = 4;
    /// What a return length holds when the service did not write one.
    const UNTOUCHED: u32 = 0xEEEE_EEEE;
    const NOTHING: Handle = Handle::from_u64(0x7_7774);

    /// A buffer the size of the largest answer here, aligned as the
    /// structures are.
    #[repr(C, align(8))]
    struct Buffer([u8; 16384]);

    /// A query of `length` bytes into `buffer`: the status, and the
    /// return length.
    fn query(handle: Handle, class: u32, buffer: &mut Buffer, length: u32) -> (NTSTATUS, u32) {
        let mut returned = UNTOUCHED;
        // SAFETY: `length` is never more than the buffer holds, and the
        // return length is on this stack.
        let status = unsafe {
            NtQueryObject(
                handle,
                class,
                buffer.0.as_mut_ptr().cast::<c_void>(),
                length,
                &raw mut returned,
            )
        };
        (status, returned)
    }

    /// A query into `length` bytes at the very top of the address
    /// space, where no buffer is: only for a query that must be refused
    /// before anything is written.
    fn query_at_the_top(handle: Handle, class: u32, length: u32) -> NTSTATUS {
        let nowhere = core::ptr::null_mut::<c_void>().wrapping_byte_sub(8);
        // SAFETY: the service is to refuse the address without writing
        // to it, which is what is tested; the return length is absent.
        unsafe { NtQueryObject(handle, class, nowhere, length, core::ptr::null_mut()) }
    }

    fn word(buffer: &Buffer, at: usize) -> u32 {
        u32::from_le_bytes([
            buffer.0[at],
            buffer.0[at + 1],
            buffer.0[at + 2],
            buffer.0[at + 3],
        ])
    }

    fn half(buffer: &Buffer, at: usize) -> u16 {
        u16::from_le_bytes([buffer.0[at], buffer.0[at + 1]])
    }

    /// Where the counted string at `at` says its characters are, as an
    /// offset into the buffer.
    fn text(buffer: &Buffer, at: usize) -> usize {
        let mut address = [0u8; 8];
        address.copy_from_slice(&buffer.0[at + 8..at + 16]);
        (u64::from_le_bytes(address) as usize).wrapping_sub(buffer.0.as_ptr().addr())
    }

    fn expect(
        what: &'static str,
        got: (NTSTATUS, u32),
        want: (NTSTATUS, u32),
    ) -> Result<(), &'static str> {
        if got == want { Ok(()) } else { Err(what) }
    }

    fn event(name: Option<&[u16]>) -> Result<Handle, &'static str> {
        let string = name.map(|name| nk_ntabi::io::UNICODE_STRING {
            Length: (name.len() * 2) as u16,
            MaximumLength: (name.len() * 2) as u16,
            Buffer: name.as_ptr().cast_mut(),
        });
        let attributes = string.as_ref().map(|string| OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: core::ptr::null_mut(),
            ObjectName: core::ptr::from_ref(string),
            Attributes: 0,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        });
        let mut handle = Handle::NULL;
        // SAFETY: the handle is written to this stack; the attributes and
        // the name they point to live until the call returns.
        let status = unsafe {
            NtCreateEvent(
                &raw mut handle,
                0x001F_0003,
                attributes.as_ref().map_or(null(), core::ptr::from_ref),
                0,
                0,
            )
        };
        if status == STATUS_SUCCESS {
            Ok(handle)
        } else {
            Err("no event")
        }
    }

    fn set_flags(handle: Handle, inherit: bool, protect: bool) -> NTSTATUS {
        let flags = [u8::from(inherit), u8::from(protect)];
        // SAFETY: two bytes on this stack.
        unsafe { NtSetInformationObject(handle, FLAGS, flags.as_ptr().cast(), 2) }
    }

    pub(super) fn object() -> Result<(), &'static str> {
        let mut buffer = alloc::boxed::Box::new(Buffer([0; 16384]));
        let buffer = &mut *buffer;
        let unnamed = event(None)?;
        let name: alloc::vec::Vec<u16> = "\\KernelObjects\\nk-ob-query".encode_utf16().collect();
        let named = event(Some(&name))?;
        let verdict = (|| {
            // The basic information is given to a buffer of its own size
            // and to no other, and a refusal writes no return length.
            for length in [0, 55, 57, 64] {
                expect(
                    "basic information, wrong length",
                    query(unnamed, BASIC, buffer, length),
                    (STATUS_INFO_LENGTH_MISMATCH, UNTOUCHED),
                )?;
            }
            expect(
                "basic information",
                query(unnamed, BASIC, buffer, 56),
                (STATUS_SUCCESS, 56),
            )?;
            // No attributes, the access asked for, one handle, the event
            // type's charge (0 paged, 112 nonpaged), no name, the type's
            // name in 116 bytes.
            if (word(buffer, 0), word(buffer, 4), word(buffer, 8)) != (0, 0x001F_0003, 1)
                || (word(buffer, 16), word(buffer, 20)) != (0, 112)
                || (word(buffer, 36), word(buffer, 40)) != (0, 116)
            {
                return Err("an unnamed event's basic information is not Windows'");
            }
            if set_flags(unnamed, true, true) != STATUS_SUCCESS {
                return Err("handle flags not set");
            }
            let _ = query(unnamed, BASIC, buffer, 56);
            let both = word(buffer, 0);
            if set_flags(unnamed, false, false) != STATUS_SUCCESS || both != 3 {
                return Err("the basic information does not report the handle's attributes");
            }
            let _ = query(named, BASIC, buffer, 56);
            if word(buffer, 36) != 16 + name.len() as u32 * 2 + 2 {
                return Err("the basic information does not size the name");
            }

            // An object with no name: an empty string with no buffer, in
            // the sixteen bytes of the string's header.
            expect(
                "no name, short",
                query(unnamed, NAME, buffer, 15),
                (STATUS_INFO_LENGTH_MISMATCH, 16),
            )?;
            buffer.0[..18].fill(0xEE);
            expect(
                "no name",
                query(unnamed, NAME, buffer, 4096),
                (STATUS_SUCCESS, 16),
            )?;
            if buffer.0[..16] != [0; 16] || buffer.0[16..18] != [0xEE; 2] {
                return Err("an object with no name is not given an empty string");
            }
            // A name: header, characters, terminator; a buffer a byte
            // short of that is a length mismatch that says how much.
            let needed = 16 + name.len() as u32 * 2 + 2;
            for length in [0, 16, needed - 1] {
                expect(
                    "name, short",
                    query(named, NAME, buffer, length),
                    (STATUS_INFO_LENGTH_MISMATCH, needed),
                )?;
            }
            expect(
                "name",
                query(named, NAME, buffer, needed),
                (STATUS_SUCCESS, needed),
            )?;
            let characters = (0..name.len()).map(|at| half(buffer, 16 + at * 2));
            if usize::from(half(buffer, 0)) != name.len() * 2
                || half(buffer, 2) != half(buffer, 0) + 2
                || text(buffer, 0) != 16
                || !characters.eq(name.iter().copied())
            {
                return Err("an object's name is not written as Windows writes it");
            }

            // The type: 104 bytes, then the name and its terminator,
            // rounded up to eight.
            for length in [0, 104, 116, 119] {
                expect(
                    "type, short",
                    query(unnamed, TYPE, buffer, length),
                    (STATUS_INFO_LENGTH_MISMATCH, 120),
                )?;
            }
            expect(
                "type",
                query(unnamed, TYPE, buffer, 120),
                (STATUS_SUCCESS, 120),
            )?;
            let index = u32::from(object::EVENT_TYPE.index());
            if (half(buffer, 0), half(buffer, 2), text(buffer, 0)) != (10, 12, 104)
                || buffer.0[104..116] != *b"E\0v\0e\0n\0t\0\0\0"
                || word(buffer, 64) != 0x100
                || [68, 72, 76, 80, 84].map(|at| word(buffer, at))
                    != [
                        0x0002_0001,
                        0x0002_0002,
                        0x0012_0000,
                        0x001F_0003,
                        0x001F_0003,
                    ]
                || word(buffer, 88) != index << 16
                || [92, 96, 100].map(|at| word(buffer, at)) != [512, 0, 112]
            {
                return Err("the event type is not described as Windows describes it");
            }
            let mut described = [0u8; 120];
            described.copy_from_slice(&buffer.0[..120]);

            // Every type: asked of no object, so any handle value does.
            // Four bytes get the count; fewer are told to bring eight.
            expect(
                "types, no room",
                query(Handle::NULL, TYPES, buffer, 0),
                (STATUS_INFO_LENGTH_MISMATCH, 8),
            )?;
            let (status, needed) = query(NOTHING, TYPES, buffer, 4);
            let count = word(buffer, 0) as usize;
            if status != STATUS_INFO_LENGTH_MISMATCH || count < 38 || needed as usize > 16384 {
                return Err("the count of types is not given to four bytes");
            }
            expect(
                "types, a byte short",
                query(Handle::NULL, TYPES, buffer, needed - 1),
                (STATUS_INFO_LENGTH_MISMATCH, needed),
            )?;
            expect(
                "types",
                query(unnamed, TYPES, buffer, needed),
                (STATUS_SUCCESS, needed),
            )?;
            let (mut at, mut found) = (8, false);
            for _ in 0..count {
                if at + 104 > needed as usize || text(buffer, at) != at + 104 {
                    return Err("a type in the list does not carry its name behind it");
                }
                if word(buffer, at + 88) >> 16 == index {
                    // The same bytes as the type alone, but for where the
                    // name's characters are.
                    found = buffer.0[at..at + 8] == described[..8]
                        && buffer.0[at + 16..at + 120] == described[16..];
                }
                at += 104 + usize::from(half(buffer, at + 2)).next_multiple_of(8);
            }
            if at != needed as usize || !found {
                return Err(
                    "the list of types does not end where it says, or lacks the event type",
                );
            }

            // The handle's flags take two bytes or more; the handle is
            // judged before the class, and an unknown class is refused.
            expect(
                "flags, short",
                query(unnamed, FLAGS, buffer, 1),
                (STATUS_INFO_LENGTH_MISMATCH, 2),
            )?;
            expect(
                "flags",
                query(unnamed, FLAGS, buffer, 3),
                (STATUS_SUCCESS, 2),
            )?;
            for class in [5, 6, 7, 8, 100, u32::MAX] {
                expect(
                    "unknown class",
                    query(unnamed, class, buffer, 4096),
                    (STATUS_INVALID_INFO_CLASS, UNTOUCHED),
                )?;
            }
            // A buffer at the top of the address space is refused, and
            // no address beyond the end is computed for it.
            for (class, length) in [(NAME, 4096), (TYPE, 4096), (TYPES, 16384)] {
                if query_at_the_top(named, class, length) != STATUS_ACCESS_VIOLATION {
                    return Err("a buffer at the top of the address space is not refused");
                }
            }
            for class in [BASIC, NAME, TYPE, FLAGS, 99] {
                expect(
                    "no such handle",
                    query(NOTHING, class, buffer, 0),
                    (STATUS_INVALID_HANDLE, UNTOUCHED),
                )?;
            }
            // Timer vs IRTimer and UserApcReserve vs IoCompletionReserve
            // report distinct type names, indices, and nonpaged pool charges.
            let mut h_timer = Handle::NULL;
            let mut h_ir = Handle::NULL;
            let mut h_apc_res = Handle::NULL;
            let mut h_iocp_res = Handle::NULL;
            // SAFETY: handles written to this stack; null OA and reserved args.
            let made_four = unsafe {
                crate::syscall::nt::NtCreateTimer(
                    &raw mut h_timer,
                    0x001F_0003,
                    core::ptr::null(),
                    0,
                ) == STATUS_SUCCESS
                    && crate::syscall::nt::NtCreateTimer2(
                        &raw mut h_ir,
                        core::ptr::null_mut(),
                        core::ptr::null(),
                        0,
                        0x001F_0003,
                    ) == STATUS_SUCCESS
                    && crate::syscall::nt::NtAllocateReserveObject(
                        &raw mut h_apc_res,
                        core::ptr::null(),
                        0,
                    ) == STATUS_SUCCESS
                    && crate::syscall::nt::NtAllocateReserveObject(
                        &raw mut h_iocp_res,
                        core::ptr::null(),
                        1,
                    ) == STATUS_SUCCESS
            };
            let four_ok = (|| {
                if !made_four {
                    return Err("could not create Timer/IRTimer/Reserve handles");
                }
                let cases: [(Handle, &[u8], u32); 4] = [
                    (h_timer, b"T\0i\0m\0e\0r\0\0\0", 416),
                    (h_ir, b"I\0R\0T\0i\0m\0e\0r\0\0\0", 256),
                    (
                        h_apc_res,
                        b"U\0s\0e\0r\0A\0p\0c\0R\0e\0s\0e\0r\0v\0e\0\0\0",
                        184,
                    ),
                    (
                        h_iocp_res,
                        b"I\0o\0C\0o\0m\0p\0l\0e\0t\0i\0o\0n\0R\0e\0s\0e\0r\0v\0e\0\0\0",
                        176,
                    ),
                ];
                for (h, name_utf16, np_charge) in cases {
                    let (st, _) = query(h, TYPE, buffer, 4096);
                    let end = 104 + name_utf16.len();
                    if st != STATUS_SUCCESS
                        || buffer.0[104..end] != *name_utf16
                        || word(buffer, 100) != np_charge
                    {
                        return Err("split Timer/Reserve type reported wrong name or pool charge");
                    }
                }
                // ObFindHandleForObject honors HandleInformation ([attrs, access]).
                // SAFETY: kernel-mode selftest referencing `h_timer`.
                let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
                let (obj, _) = crate::object::handle::reference_for(h_timer.as_u64(), None, 0, &rq)
                    .map_err(|_| "reference timer failed")?;
                let obj_ptr: *mut core::ffi::c_void = core::ptr::without_provenance_mut(obj.addr());
                let mut found_h = Handle::NULL;
                let wrong_access = [0u32, 0x0001_0000u32];
                let wrong_attrs = [nk_ntabi::ob::OBJ_INHERIT, 0x001F_0003u32];
                let right_info = [0u32, 0x001F_0003u32];
                // SAFETY: `obj` keeps the timer referenced; stack buffers are valid.
                let (m_wrong_acc, m_wrong_attr, m_right) = unsafe {
                    (
                        crate::object::exports::ObFindHandleForObject(
                            core::ptr::null_mut(),
                            obj_ptr,
                            core::ptr::null(),
                            wrong_access.as_ptr().cast(),
                            &raw mut found_h,
                        ),
                        crate::object::exports::ObFindHandleForObject(
                            core::ptr::null_mut(),
                            obj_ptr,
                            core::ptr::null(),
                            wrong_attrs.as_ptr().cast(),
                            &raw mut found_h,
                        ),
                        crate::object::exports::ObFindHandleForObject(
                            core::ptr::null_mut(),
                            obj_ptr,
                            core::ptr::null(),
                            right_info.as_ptr().cast(),
                            &raw mut found_h,
                        ),
                    )
                };
                if m_wrong_acc != 0 || m_wrong_attr != 0 || m_right == 0 || found_h != h_timer {
                    return Err("ObFindHandleForObject did not filter by HandleInformation");
                }
                Ok(())
            })();
            for h in [h_timer, h_ir, h_apc_res, h_iocp_res] {
                if !h.is_null() {
                    let _ = NtClose(h);
                }
            }
            four_ok?;
            Ok(())
        })();
        let _ = NtClose(unnamed);
        let _ = NtClose(named);
        verdict
    }
}

/// What access a handle carries when it is made, against Windows 10 19045
/// (measured from user mode on the test oracle): no right outside its
/// type's valid access mask, whatever was asked for and whoever granted
/// it, except `ACCESS_SYSTEM_SECURITY`, which every type's handles may
/// carry. The handles here are made by kernel mode, for which NK applies
/// the same mask; what Windows does for a kernel handle was not measured.
mod valid_access {
    use crate::syscall::nt::{
        NtClose, NtCreateDirectoryObject, NtCreateEvent, NtCreateMutant, NtDuplicateObject,
        NtQueryObject,
    };
    use core::ptr::null;
    use nk_ntabi::ob::Handle;
    use nk_ntabi::status::STATUS_SUCCESS;

    const CURRENT_PROCESS: Handle = Handle::from_u64(u64::MAX);
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;

    /// The access `handle` carries, and the handle closed.
    fn granted(handle: Handle) -> Option<u32> {
        let mut basic = [0u32; 14];
        // SAFETY: the buffer is 56 bytes of this stack.
        let status = unsafe {
            NtQueryObject(
                handle,
                0,
                basic.as_mut_ptr().cast(),
                56,
                core::ptr::null_mut(),
            )
        };
        let _ = NtClose(handle);
        (status == STATUS_SUCCESS).then_some(basic[1])
    }

    fn event(access: u32) -> Option<u32> {
        let mut handle = Handle::NULL;
        // SAFETY: the handle is written to this stack.
        let status = unsafe { NtCreateEvent(&raw mut handle, access, null(), 0, 0) };
        (status == STATUS_SUCCESS).then(|| granted(handle))?
    }

    fn mutant(access: u32) -> Option<u32> {
        let mut handle = Handle::NULL;
        // SAFETY: the handle is written to this stack.
        let status = unsafe { NtCreateMutant(&raw mut handle, access, null(), 0) };
        (status == STATUS_SUCCESS).then(|| granted(handle))?
    }

    fn directory(access: u32) -> Option<u32> {
        let mut handle = Handle::NULL;
        // SAFETY: the handle is written to this stack.
        let status = unsafe { NtCreateDirectoryObject(&raw mut handle, access, null()) };
        (status == STATUS_SUCCESS).then(|| granted(handle))?
    }

    /// A duplicate of a full-access event's handle asked for `access`.
    fn duplicate(access: u32) -> Option<u32> {
        let mut source = Handle::NULL;
        // SAFETY: the handle is written to this stack.
        let status = unsafe { NtCreateEvent(&raw mut source, 0x001F_0003, null(), 0, 0) };
        if status != STATUS_SUCCESS {
            return None;
        }
        let mut second = Handle::NULL;
        // SAFETY: the handle is written to this stack.
        let status = unsafe {
            NtDuplicateObject(
                CURRENT_PROCESS,
                source,
                CURRENT_PROCESS,
                &raw mut second,
                access,
                0,
                0,
            )
        };
        let _ = NtClose(source);
        (status == STATUS_SUCCESS).then(|| granted(second))?
    }

    pub(super) fn handles() -> Result<(), &'static str> {
        // An event's valid access is 0x1F0003.
        for (asked, carried) in [
            (0, 0),
            (1, 1),
            (4, 0),
            (0xFFFF, 3),
            (0x001F_0007, 0x001F_0003),
            (0x001F_FFFF, 0x001F_0003),
            (0x00E0_0000, 0),
            (MAXIMUM_ALLOWED, 0x001F_0003),
            (GENERIC_ALL, 0x001F_0003),
            (ACCESS_SYSTEM_SECURITY, ACCESS_SYSTEM_SECURITY),
            (0xFFFF_FFFF, 0x011F_0003),
            (0xFEFF_FFFF, 0x001F_0003),
        ] {
            if event(asked) != Some(carried) {
                return Err("a new event's handle carries access Windows' would not");
            }
        }
        // A mutant's is 0x1F0001, a directory's 0xF000F: no SYNCHRONIZE.
        if mutant(0x001F_FFFF) != Some(0x001F_0001) || mutant(0xFFFF) != Some(1) {
            return Err("a new mutant's handle carries access Windows' would not");
        }
        if directory(0x001F_FFFF) != Some(0x000F_000F)
            || directory(0x0010_0000) != Some(0)
            || directory(MAXIMUM_ALLOWED) != Some(0x000F_000F)
        {
            return Err("a new directory's handle carries access Windows' would not");
        }
        // A duplicate asked for more than the type has gets what it has.
        for (asked, carried) in [
            (4, 0),
            (0xFFFF, 3),
            (0x001F_0007, 0x001F_0003),
            (0x001F_FFFF, 0x001F_0003),
            (GENERIC_ALL, 0x001F_0003),
            (MAXIMUM_ALLOWED, 0),
        ] {
            if duplicate(asked) != Some(carried) {
                return Err("a duplicate carries access Windows' would not");
            }
        }
        // Duplicate parity checks: 0x00E0_0000 denied, null target without
        // DUPLICATE_CLOSE_SOURCE is INVALID_PARAMETER, OBJ_PROTECT_CLOSE
        // honored, OBJ_EXCLUSIVE refused, and DUPLICATE_CLOSE_SOURCE closes
        // source even when duplication fails.
        duplicate_windows_parity()?;
        // `ObDuplicateObject` with `PreviousMode = UserMode` still receives a
        // kernel-mode `TargetHandle` out-pointer (e.g. `win32kbase` duplicating
        // a client DComp shared-section handle into `dwm.exe`).
        duplicate_user_mode_kernel_target()?;
        Ok(())
    }

    fn duplicate_windows_parity() -> Result<(), &'static str> {
        use crate::syscall::nt::{
            NtClose, NtCreateEvent, NtDuplicateObject, NtSetInformationObject,
        };
        use core::ptr::null_mut;
        use nk_ntabi::ob::{OBJ_EXCLUSIVE, OBJ_PROTECT_CLOSE};
        use nk_ntabi::status::{
            STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
        };
        const DUPLICATE_CLOSE_SOURCE: u32 = 0x1;

        let mut src = Handle::NULL;
        // SAFETY: stack handle pointer.
        if unsafe { NtCreateEvent(&raw mut src, 0x001F_0003, null(), 0, 0) } != STATUS_SUCCESS {
            return Err("duplicate parity: create event failed");
        }
        let mut out = Handle::NULL;
        // 1. Null target process without DUPLICATE_CLOSE_SOURCE -> STATUS_INVALID_PARAMETER.
        // SAFETY: stack handle pointer.
        let st_null =
            unsafe { NtDuplicateObject(CURRENT_PROCESS, src, Handle::NULL, &raw mut out, 0, 0, 0) };
        if st_null != STATUS_INVALID_PARAMETER {
            let _ = NtClose(src);
            return Err("duplicate with null target and no CLOSE_SOURCE did not fail");
        }
        // 2. Access bits 0x00E0_0000 -> STATUS_ACCESS_DENIED.
        // SAFETY: stack handle pointer.
        let st_resv = unsafe {
            NtDuplicateObject(
                CURRENT_PROCESS,
                src,
                CURRENT_PROCESS,
                &raw mut out,
                0x00E0_0000,
                0,
                0,
            )
        };
        if st_resv != STATUS_ACCESS_DENIED {
            let _ = NtClose(src);
            return Err("duplicate with 0x00E0_0000 did not return STATUS_ACCESS_DENIED");
        }
        // 3. OBJ_PROTECT_CLOSE sets protect_from_close on duplicate.
        let mut prot = Handle::NULL;
        // SAFETY: stack handle pointer.
        let st_prot = unsafe {
            NtDuplicateObject(
                CURRENT_PROCESS,
                src,
                CURRENT_PROCESS,
                &raw mut prot,
                0x001F_0003,
                OBJ_PROTECT_CLOSE,
                0,
            )
        };
        if st_prot != STATUS_SUCCESS || prot.is_null() {
            let _ = NtClose(src);
            return Err("duplicate with OBJ_PROTECT_CLOSE failed");
        }
        let mut flags = [0u8; 2];
        // SAFETY: stack buffer.
        let st_q = unsafe {
            NtQueryObject(
                prot,
                4, /* ObjectHandleFlagInformation */
                flags.as_mut_ptr().cast(),
                2,
                null_mut(),
            )
        };
        let clear = [0u8; 2];
        // SAFETY: stack buffer.
        let _ = unsafe { NtSetInformationObject(prot, 4, clear.as_ptr().cast(), 2) };
        let _ = NtClose(prot);
        if st_q != STATUS_SUCCESS || flags[1] != 1 {
            let _ = NtClose(src);
            return Err("duplicate did not set OBJ_PROTECT_CLOSE on target handle");
        }
        // 4. OBJ_EXCLUSIVE refused with STATUS_INVALID_PARAMETER AND
        //    DUPLICATE_CLOSE_SOURCE closes `src` despite the failure.
        // SAFETY: stack handle pointer.
        let st_excl = unsafe {
            NtDuplicateObject(
                CURRENT_PROCESS,
                src,
                CURRENT_PROCESS,
                &raw mut out,
                0x001F_0003,
                OBJ_EXCLUSIVE,
                DUPLICATE_CLOSE_SOURCE,
            )
        };
        if st_excl != STATUS_INVALID_PARAMETER {
            let _ = NtClose(src);
            return Err("duplicate with OBJ_EXCLUSIVE did not fail with INVALID_PARAMETER");
        }
        // Source handle must already be closed.
        // SAFETY: querying closed handle must return STATUS_INVALID_HANDLE.
        let st_after = unsafe { NtQueryObject(src, 0, null_mut(), 0, null_mut()) };
        if st_after != STATUS_INVALID_HANDLE {
            let _ = NtClose(src);
            return Err("DUPLICATE_CLOSE_SOURCE did not close source handle on failure");
        }
        Ok(())
    }

    fn duplicate_user_mode_kernel_target() -> Result<(), &'static str> {
        use crate::object::exports::ObDuplicateObject;
        use crate::process::process;
        use nk_ntabi::io::USER_MODE;

        const DUPLICATE_SAME_ACCESS: u32 = 0x2;
        let src_proc = process::create_minimal(b"obdupsrc", process::system_ref(), false)
            .map_err(|_| "ob.valid-access: create src process failed")?;
        let dst_proc = process::create_minimal(b"obdupdst", process::system_ref(), false)
            .map_err(|_| "ob.valid-access: create dst process failed")?;
        let mut src_h = Handle::NULL;
        let create_st = process::with_attached_process(&src_proc, |_| {
            // SAFETY: kernel stack pointer for `src_h`; non-system attached process
            // receives a non-kernel user handle in `src_proc`'s handle table.
            unsafe { NtCreateEvent(&raw mut src_h, 0x001F_0003, null(), 0, 0) }
        });
        if create_st != STATUS_SUCCESS || src_h.is_null() {
            return Err("ob.valid-access: create source event in user process failed");
        }
        // Use a higher-half kernel pool slot (`Box`) so the test does not
        // depend on the boot thread's stack address: every real driver thread
        // stack and pool buffer lives above `USER_PROBE_ADDRESS`.
        let mut dst_h = alloc::boxed::Box::new(Handle::NULL);
        // SAFETY: `src_proc` and `dst_proc` are live `PROCESS_TYPE` objects and
        // `dst_h` is a writable kernel pointer.
        let dup_st = unsafe {
            ObDuplicateObject(
                src_proc.as_ptr(),
                src_h,
                dst_proc.as_ptr(),
                &raw mut *dst_h,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
                USER_MODE,
            )
        };
        let _ = process::with_attached_process(&src_proc, |_| NtClose(src_h));
        if !dst_h.is_null() {
            let _ = process::with_attached_process(&dst_proc, |_| NtClose(*dst_h));
        }
        if dup_st != STATUS_SUCCESS || dst_h.is_null() {
            return Err("ObDuplicateObject(UserMode) rejected kernel TargetHandle pointer");
        }
        Ok(())
    }
}

/// Private namespaces, against Windows 10 19045 (measured from user
/// mode on the test oracle): a directory with no name, found by the
/// boundary descriptor it was made with and by nothing else. The calls
/// here are kernel mode's, which skips what Windows asks of a user-mode
/// caller: that it hold every SID of the descriptor, and `DELETE` on the
/// handle it deletes by.
mod private_namespace {
    use crate::executive::pushlock::{PassiveRank, PushLock};
    use crate::syscall::nt::{
        NtClose, NtCompareObjects, NtCreateDirectoryObject, NtCreateEvent,
        NtCreatePrivateNamespace, NtDeletePrivateNamespace, NtOpenEvent, NtOpenPrivateNamespace,
        NtQueryObject,
    };
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::ptr::null;
    use nk_ntabi::io::UNICODE_STRING;
    use nk_ntabi::ob::{Handle, OBJ_CASE_INSENSITIVE, OBJ_EXCLUSIVE, OBJECT_ATTRIBUTES};
    use nk_ntabi::status::{
        NTSTATUS, STATUS_ACCESS_VIOLATION, STATUS_DUPLICATE_NAME, STATUS_DUPLICATE_OBJECTID,
        STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_COLLISION,
        STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
        STATUS_OBJECT_TYPE_MISMATCH, STATUS_SUCCESS,
    };

    const ALL: u32 = 0x000F_000F;
    /// S-1-1-0, which every token holds.
    const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    /// S-1-5-32-544.
    const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];

    /// A boundary descriptor as `RtlCreateBoundaryDescriptor` and
    /// `RtlAddSIDToBoundaryDescriptor` build one: `name`, then each SID.
    fn boundary(name: &str, flags: u32, sids: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut item = |kind: u32, data: &[u8], size: usize| {
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&((8 + size) as u32).to_le_bytes());
            out.extend_from_slice(data);
            out.resize(out.len().next_multiple_of(8), 0);
        };
        let text: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        item(1, &text, text.len());
        for sid in sids {
            // Windows rounds a SID item's size up to eight bytes.
            item(2, sid, sid.len().next_multiple_of(8));
        }
        let mut all = Vec::new();
        for word in [1, 1 + sids.len() as u32, (16 + out.len()) as u32, flags] {
            all.extend_from_slice(&word.to_le_bytes());
        }
        all.extend_from_slice(&out);
        all
    }

    fn attributes(root: Handle, name: Option<&UNICODE_STRING>) -> OBJECT_ATTRIBUTES {
        OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: root.as_raw(),
            ObjectName: name.map_or(null(), core::ptr::from_ref),
            Attributes: 0,
            SecurityDescriptor: core::ptr::null_mut(),
            SecurityQualityOfService: core::ptr::null_mut(),
        }
    }

    fn create(boundary: &[u8]) -> (NTSTATUS, Handle) {
        let mut handle = Handle::NULL;
        // SAFETY: the handle is written to this stack; the descriptor is
        // as long as its header says or is refused by its header.
        let status = unsafe {
            NtCreatePrivateNamespace(&raw mut handle, ALL, null(), boundary.as_ptr().cast())
        };
        (status, handle)
    }

    fn open(boundary: &[u8]) -> (NTSTATUS, Handle) {
        let mut handle = Handle::NULL;
        // SAFETY: as in `create`.
        let status = unsafe {
            NtOpenPrivateNamespace(&raw mut handle, ALL, null(), boundary.as_ptr().cast())
        };
        (status, handle)
    }

    /// The status of an open, whose handle, if there is one, is closed.
    fn opens(boundary: &[u8]) -> NTSTATUS {
        let (status, handle) = open(boundary);
        if status == STATUS_SUCCESS {
            let _ = NtClose(handle);
        }
        status
    }

    /// The status of a create, whose namespace, if made, is closed.
    fn creates(boundary: &[u8]) -> NTSTATUS {
        let (status, handle) = create(boundary);
        if status == STATUS_SUCCESS {
            let _ = NtClose(handle);
        }
        status
    }

    /// An event called `name` in the directory `root`: made, or opened,
    /// with optional `OBJECT_ATTRIBUTES.Attributes` flags.
    fn event_attrs(root: Handle, name: &str, make: bool, attrs: u32) -> (NTSTATUS, Handle) {
        let text: Vec<u16> = name.encode_utf16().collect();
        let string = UNICODE_STRING {
            Length: (text.len() * 2) as u16,
            MaximumLength: (text.len() * 2) as u16,
            Buffer: text.as_ptr().cast_mut(),
        };
        let mut attributes = attributes(root, Some(&string));
        attributes.Attributes = attrs;
        let mut handle = Handle::NULL;
        // SAFETY: the handle is written to this stack; the attributes
        // and the name they point to live until the call returns.
        let status = unsafe {
            if make {
                NtCreateEvent(&raw mut handle, 0x001F_0003, &raw const attributes, 0, 0)
            } else {
                NtOpenEvent(&raw mut handle, 0x001F_0003, &raw const attributes)
            }
        };
        (status, handle)
    }

    /// An event called `name` in the directory `root`: made, or opened.
    fn event(root: Handle, name: &str, make: bool) -> (NTSTATUS, Handle) {
        event_attrs(root, name, make, 0)
    }

    /// The name `NtQueryObject` gives for `handle`: `None` for no name.
    fn name_of(handle: Handle) -> Option<alloc::string::String> {
        #[repr(C, align(8))]
        struct Buffer([u8; 512]);
        let mut buffer = Buffer([0; 512]);
        // SAFETY: the buffer is 512 bytes of this stack.
        let status = unsafe {
            NtQueryObject(
                handle,
                1,
                buffer.0.as_mut_ptr().cast::<c_void>(),
                512,
                core::ptr::null_mut(),
            )
        };
        let length = usize::from(u16::from_le_bytes([buffer.0[0], buffer.0[1]]));
        if status != STATUS_SUCCESS || length == 0 {
            return None;
        }
        let text: Vec<u16> = (0..length / 2)
            .map(|at| u16::from_le_bytes([buffer.0[16 + at * 2], buffer.0[17 + at * 2]]))
            .collect();
        Some(alloc::string::String::from_utf16_lossy(&text))
    }

    fn expect(what: &'static str, got: NTSTATUS, want: NTSTATUS) -> Result<(), &'static str> {
        if got == want { Ok(()) } else { Err(what) }
    }

    pub(super) fn services() -> Result<(), &'static str> {
        let named = boundary("NkBoundary", 0, &[&EVERYONE]);
        expect(
            "open before it exists",
            opens(&named),
            STATUS_OBJECT_PATH_NOT_FOUND,
        )?;
        let (status, first) = create(&named);
        expect("create", status, STATUS_SUCCESS)?;
        let verdict = (|| {
            if name_of(first).is_some() {
                return Err("a private namespace's directory has a name");
            }
            expect(
                "create again",
                creates(&named),
                STATUS_OBJECT_NAME_COLLISION,
            )?;
            // It is found by the same items and by nothing else: not
            // the name alone, another name, the name in another case,
            // or one SID more. The flags take no part.
            let (status, second) = open(&named);
            expect("open", status, STATUS_SUCCESS)?;
            let same = NtCompareObjects(first, second);
            let _ = NtClose(second);
            expect("the opened one is the made one", same, STATUS_SUCCESS)?;
            for flags in [1, 2, 0x82, u32::MAX] {
                let flagged = boundary("NkBoundary", flags, &[&EVERYONE]);
                expect("open by flags", opens(&flagged), STATUS_SUCCESS)?;
                expect(
                    "create by flags",
                    creates(&flagged),
                    STATUS_OBJECT_NAME_COLLISION,
                )?;
            }
            for other in [
                boundary("NkBoundary", 0, &[]),
                boundary("NkOther", 0, &[&EVERYONE]),
                boundary("nkboundary", 0, &[&EVERYONE]),
                boundary("NkBoundary", 0, &[&EVERYONE, &ADMINISTRATORS]),
            ] {
                expect(
                    "open by another boundary",
                    opens(&other),
                    STATUS_OBJECT_PATH_NOT_FOUND,
                )?;
            }
            // The SIDs name it in whatever order they come.
            let (status, ordered) = create(&boundary("NkOrder", 0, &[&EVERYONE, &ADMINISTRATORS]));
            let other_way = opens(&boundary("NkOrder", 0, &[&ADMINISTRATORS, &EVERYONE]));
            let _ = NtClose(ordered);
            expect("create by two SIDs", status, STATUS_SUCCESS)?;
            expect(
                "open by the SIDs the other way round",
                other_way,
                STATUS_SUCCESS,
            )?;

            // What is not a descriptor is refused, each in its way.
            let mut bad = named.clone();
            bad[0] = 2;
            expect("version 2", creates(&bad), STATUS_INVALID_PARAMETER)?;
            expect("version 2, open", opens(&bad), STATUS_INVALID_PARAMETER)?;
            let mut bad = named.clone();
            bad[4] = 1;
            expect("one item of two", creates(&bad), STATUS_INVALID_PARAMETER)?;
            let mut bad = named.clone();
            bad[8] = 8;
            expect("a size of 8", creates(&bad), STATUS_INVALID_PARAMETER)?;
            // Windows' limit, refused before anything past the header
            // is read.
            let mut bad = named.clone();
            bad[8..12].copy_from_slice(&0x8000u32.to_le_bytes());
            expect("a size of 32768", creates(&bad), STATUS_INVALID_PARAMETER)?;
            expect(
                "a size of 32768, open",
                opens(&bad),
                STATUS_INVALID_PARAMETER,
            )?;
            let mut bad = named.clone();
            bad[16] = 9;
            expect("an unknown item", creates(&bad), STATUS_INVALID_PARAMETER)?;
            let one = boundary("NkTwoNames", 0, &[]);
            let mut two = one.clone();
            two.extend_from_slice(&one[16..]);
            two[4] = 2;
            two[8] = two.len() as u8;
            expect("two names", creates(&two), STATUS_DUPLICATE_NAME)?;
            // No SID twice, and one integrity label at most: the two
            // SID items, each 24 bytes after the 24 of the name's,
            // become labels.
            let mut twice = boundary("NkTwice!", 0, &[&EVERYONE, &EVERYONE]);
            expect("a SID twice", creates(&twice), STATUS_INVALID_PARAMETER)?;
            expect("a SID twice, open", opens(&twice), STATUS_INVALID_PARAMETER)?;
            twice[40] = 3;
            twice[64] = 3;
            expect("two labels", creates(&twice), STATUS_DUPLICATE_OBJECTID)?;
            let mut handle = Handle::NULL;
            // SAFETY: the handle is written to this stack.
            let none = unsafe { NtCreatePrivateNamespace(&raw mut handle, ALL, null(), null()) };
            expect("no descriptor", none, STATUS_ACCESS_VIOLATION)?;
            // SAFETY: as above.
            let none = unsafe { NtOpenPrivateNamespace(&raw mut handle, ALL, null(), null()) };
            expect("no descriptor, open", none, STATUS_ACCESS_VIOLATION)?;

            // The directory is made with no name, and one cannot be
            // given: not a name, not a directory to make it in.
            let text: Vec<u16> = "\\BaseNamedObjects\\nk-private".encode_utf16().collect();
            let string = UNICODE_STRING {
                Length: (text.len() * 2) as u16,
                MaximumLength: (text.len() * 2) as u16,
                Buffer: text.as_ptr().cast_mut(),
            };
            let fresh = boundary("NkFresh", 0, &[]);
            for attributes in [
                attributes(Handle::NULL, Some(&string)),
                attributes(first, None),
            ] {
                // SAFETY: the handle is written to this stack; the
                // attributes and the descriptor live until the return.
                let status = unsafe {
                    NtCreatePrivateNamespace(
                        &raw mut handle,
                        ALL,
                        &raw const attributes,
                        fresh.as_ptr().cast(),
                    )
                };
                expect("a name or a root", status, STATUS_OBJECT_NAME_INVALID)?;
            }

            // OBJ_EXCLUSIVE creates an exclusive private namespace directory.
            {
                let excl_b = boundary("NkExclPns", 0, &[&EVERYONE]);
                let mut excl_oa = attributes(Handle::NULL, None);
                excl_oa.Attributes = OBJ_EXCLUSIVE;
                let mut excl_h = Handle::NULL;
                // SAFETY: stack locals outlive the call.
                let st_excl = unsafe {
                    NtCreatePrivateNamespace(
                        &raw mut excl_h,
                        ALL,
                        &raw const excl_oa,
                        excl_b.as_ptr().cast(),
                    )
                };
                if st_excl == STATUS_SUCCESS {
                    let _ = NtClose(excl_h);
                }
                expect(
                    "create exclusive private namespace",
                    st_excl,
                    STATUS_SUCCESS,
                )?;
            }

            // What is made in it is named below `\...`, where Windows
            // puts whatever is in a directory no path leads to.
            let (status, inside) = event(first, "evt", true);
            expect("an event in it", status, STATUS_SUCCESS)?;
            let name = name_of(inside);
            let (again, _) = event(first, "evt", true);
            let (case_miss, miss_h) = event(first, "EVT", false);
            if case_miss == STATUS_SUCCESS {
                let _ = NtClose(miss_h);
            }
            let (other_case, opened) = event_attrs(first, "EVT", false, OBJ_CASE_INSENSITIVE);
            let _ = NtClose(opened);
            let _ = NtClose(inside);
            if name.as_deref() != Some("\\...\\evt") {
                return Err("an event in a private namespace is not named \\...\\evt");
            }
            expect("the event again", again, STATUS_OBJECT_NAME_COLLISION)?;
            expect(
                "the event in another case without OBJ_CASE_INSENSITIVE",
                case_miss,
                STATUS_OBJECT_NAME_NOT_FOUND,
            )?;
            expect(
                "the event in another case with OBJ_CASE_INSENSITIVE",
                other_case,
                STATUS_SUCCESS,
            )?;

            // The same goes for what is in a directory that has lost
            // its name.
            let text: Vec<u16> = "\\BaseNamedObjects\\nk-private-d".encode_utf16().collect();
            let string = UNICODE_STRING {
                Length: (text.len() * 2) as u16,
                MaximumLength: (text.len() * 2) as u16,
                Buffer: text.as_ptr().cast_mut(),
            };
            let attributes = attributes(Handle::NULL, Some(&string));
            let mut lost = Handle::NULL;
            // SAFETY: the handle is written to this stack; the attributes
            // and the name they point to live until the call returns.
            let _ = unsafe { NtCreateDirectoryObject(&raw mut lost, ALL, &raw const attributes) };
            let (status, inside) = event(lost, "in", true);
            let _ = NtClose(lost);
            let name = name_of(inside);
            let _ = NtClose(inside);
            expect("an event in a named directory", status, STATUS_SUCCESS)?;
            if name.as_deref() != Some("\\...\\in") {
                return Err("an event in a directory that lost its name is not named \\...\\in");
            }

            // Only a private namespace's directory deletes one.
            let (_, an_event) = event(Handle::NULL, "\\BaseNamedObjects\\nk-private-e", true);
            let by_event = NtDeletePrivateNamespace(an_event);
            let _ = NtClose(an_event);
            expect("delete by an event", by_event, STATUS_OBJECT_TYPE_MISMATCH)?;
            let mut plain = Handle::NULL;
            // SAFETY: the handle is written to this stack.
            let _ = unsafe { NtCreateDirectoryObject(&raw mut plain, ALL, null()) };
            let by_plain = NtDeletePrivateNamespace(plain);
            let _ = NtClose(plain);
            expect("delete by a directory", by_plain, STATUS_INVALID_HANDLE)?;
            expect(
                "delete by no handle",
                NtDeletePrivateNamespace(Handle::from_u64(0x7_7774)),
                STATUS_INVALID_HANDLE,
            )?;

            // Deleted, it is found no more; its handles go on working,
            // and its boundary is free to name another.
            expect("delete", NtDeletePrivateNamespace(first), STATUS_SUCCESS)?;
            expect(
                "open after delete",
                opens(&named),
                STATUS_OBJECT_PATH_NOT_FOUND,
            )?;
            expect(
                "delete again",
                NtDeletePrivateNamespace(first),
                STATUS_INVALID_HANDLE,
            )?;
            let (status, inside) = event(first, "later", true);
            let _ = NtClose(inside);
            expect("an event in it after delete", status, STATUS_SUCCESS)?;
            let (status, next) = create(&named);
            expect("create by the same boundary", status, STATUS_SUCCESS)?;

            // The last handle closing ends it too, whatever of its
            // contents is still open.
            let (_, kept) = event(next, "kept", true);
            let _ = NtClose(next);
            let after = opens(&named);
            let _ = NtClose(kept);
            expect(
                "open after the last handle closed",
                after,
                STATUS_OBJECT_PATH_NOT_FOUND,
            )?;
            expect("create a third time", creates(&named), STATUS_SUCCESS)?;
            expect(
                "open after that one closed",
                opens(&named),
                STATUS_OBJECT_PATH_NOT_FOUND,
            )
        })();
        let _ = NtClose(first);
        verdict
    }

    /// A lock ranked above the namespace's. A close under it cannot
    /// take the namespace's lock, and leaves the check of the object's
    /// place in the namespace to a worker.
    static ABOVE_THE_NAMESPACE: PushLock<()> = PushLock::ranked(PassiveRank::AlpcState, ());

    /// The last handle of a private namespace closes where the
    /// namespace's lock cannot be taken: the namespace still ends, and
    /// its boundary is free again.
    pub(super) fn closed_under_a_lock() -> Result<(), &'static str> {
        let named = boundary("NkDeferred", 0, &[&EVERYONE]);
        let (status, handle) = create(&named);
        expect("create", status, STATUS_SUCCESS)?;
        {
            let _held = ABOVE_THE_NAMESPACE.lock();
            let _ = NtClose(handle);
        }
        // A create that collides makes no handle, so it is the worker
        // and nothing here that ends the namespace.
        let pause: i64 = -20_000;
        for _ in 0..500 {
            if creates(&named) == STATUS_SUCCESS {
                return Ok(());
            }
            // SAFETY: the interval is on this stack; the thread is at
            // PASSIVE_LEVEL and holds no lock.
            let _ =
                unsafe { crate::kcore::exports::KeDelayExecutionThread(0, 0, &raw const pause) };
        }
        // Left as it is, it would fail every later run of this test.
        let (_, stuck) = open(&named);
        let _ = NtClose(stuck);
        Err("a private namespace whose last handle closed under a lock is still there")
    }
}

/// `NtClose` of a pseudo-handle and `NtSetInformationObject`, against
/// Windows 10 19045 (measured from user mode on the test oracle).
mod handle_services {
    use crate::object::exports::{
        ObCloseHandle, ObOpenObjectByPointer, ObQueryObjectAuditingByHandle,
        ObReferenceObjectByHandle, ObfDereferenceObject,
    };
    use crate::syscall::nt::{
        NtClose, NtCreateDirectoryObject, NtCreateEvent, NtDuplicateObject, NtQueryObject,
        NtSetInformationObject,
    };
    use core::ptr::null;
    use nk_ntabi::ob::Handle;
    use nk_ntabi::status::{
        NTSTATUS, STATUS_ACCESS_DENIED, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE,
        STATUS_INVALID_INFO_CLASS, STATUS_OBJECT_TYPE_MISMATCH, STATUS_SUCCESS,
    };

    const USER_MODE: i8 = 1;
    const FLAGS: u32 = 4;

    fn expect(what: &'static str, got: NTSTATUS, want: NTSTATUS) -> Result<(), &'static str> {
        if got == want { Ok(()) } else { Err(what) }
    }

    /// A user-mode caller's `NtClose` of the handles that name the
    /// caller itself, its thread and its tokens succeeds and closes
    /// nothing; the value below them is no handle.
    pub(super) fn close_pseudo() -> Result<(), &'static str> {
        for pseudo in 1..=6u64 {
            expect(
                "close of a pseudo-handle",
                ObCloseHandle(Handle::from_u64(0u64.wrapping_sub(pseudo)), USER_MODE),
                STATUS_SUCCESS,
            )?;
        }
        for none in [0u64.wrapping_sub(7), 0, 1, 3, 0x7_7774] {
            expect(
                "close of no handle",
                ObCloseHandle(Handle::from_u64(none), USER_MODE),
                STATUS_INVALID_HANDLE,
            )?;
        }
        Ok(())
    }

    fn set(handle: Handle, class: u32, bytes: &[u8], length: u32) -> NTSTATUS {
        // SAFETY: `bytes` is at least `length` bytes wherever the service
        // is to read them.
        unsafe { NtSetInformationObject(handle, class, bytes.as_ptr().cast(), length) }
    }

    /// The handle's inherit and protect flags, as `NtQueryObject` reads them.
    fn flags(handle: Handle) -> [u8; 2] {
        let mut flags = [0xEEu8; 2];
        // SAFETY: two bytes on this stack.
        let _ = unsafe {
            NtQueryObject(
                handle,
                FLAGS,
                flags.as_mut_ptr().cast(),
                2,
                core::ptr::null_mut(),
            )
        };
        flags
    }

    pub(super) fn set_information() -> Result<(), &'static str> {
        let (mut event, mut directory) = (Handle::NULL, Handle::NULL);
        // SAFETY: each handle is written to this stack.
        let made = unsafe {
            NtCreateEvent(&raw mut event, 0x001F_0003, null(), 0, 0) == STATUS_SUCCESS
                && NtCreateDirectoryObject(&raw mut directory, 0x000F_000F, null())
                    == STATUS_SUCCESS
        };
        let verdict = (|| {
            if !made {
                return Err("no event or no directory");
            }
            // The flags are two bytes and no other length will do; any
            // byte that is not zero is a yes.
            for length in [0, 1, 3, 4] {
                expect(
                    "flags of another length",
                    set(event, FLAGS, &[1, 1, 1, 1], length),
                    STATUS_INFO_LENGTH_MISMATCH,
                )?;
            }
            if flags(event) != [0, 0] {
                return Err("flags of another length were set");
            }
            expect("flags", set(event, FLAGS, &[7, 0x80], 2), STATUS_SUCCESS)?;
            if flags(event) != [1, 1] {
                return Err("a byte that is not zero was not a yes");
            }
            expect("flags off", set(event, FLAGS, &[0, 0], 2), STATUS_SUCCESS)?;
            // A handle that is none is access denied, as Windows has it.
            for none in [Handle::NULL, Handle::from_u64(0x7_7774)] {
                expect(
                    "flags of no handle",
                    set(none, FLAGS, &[0, 0], 2),
                    STATUS_ACCESS_DENIED,
                )?;
            }
            // The classes that are only queried, and those that are not,
            // are refused before the handle is looked at.
            for class in [0, 1, 2, 3, 7, 8, 100] {
                expect(
                    "a class that is not set",
                    set(Handle::from_u64(0x7_7774), class, &[0, 0], 2),
                    STATUS_INVALID_INFO_CLASS,
                )?;
            }
            // The two session classes are a directory's.
            for class in [5, 6] {
                expect(
                    "a session class on an event",
                    set(event, class, &[], 0),
                    STATUS_OBJECT_TYPE_MISMATCH,
                )?;
                expect(
                    "a session class on no handle",
                    set(Handle::NULL, class, &[], 0),
                    STATUS_INVALID_HANDLE,
                )?;
                expect(
                    "a session class on a directory",
                    set(directory, class, &[], 0),
                    STATUS_SUCCESS,
                )?;
            }
            // Class 6 (ObjectSessionObjectInformation) fails on repeat.
            expect(
                "session object class a second time",
                set(directory, 6, &[], 0),
                STATUS_ACCESS_DENIED,
            )?;
            Ok(())
        })();
        let _ = set(event, FLAGS, &[0, 0], 2);
        let _ = NtClose(event);
        let _ = NtClose(directory);
        verdict
    }

    /// `ObQueryObjectAuditingByHandle`'s answer, and the handle attributes
    /// `ObReferenceObjectByHandle` and `NtQueryObject` give, which must be
    /// the same.
    fn audited(handle: Handle) -> Result<(u8, u32), &'static str> {
        let (mut audit, mut object) = (0xEEu8, core::ptr::null_mut());
        let (mut information, mut basic) = ([0u32; 2], [0u32; 14]);
        // SAFETY: each out-parameter is on this stack and as long as said.
        let answered = unsafe {
            ObQueryObjectAuditingByHandle(handle, &raw mut audit) == STATUS_SUCCESS
                && NtQueryObject(
                    handle,
                    0,
                    basic.as_mut_ptr().cast(),
                    56,
                    core::ptr::null_mut(),
                ) == STATUS_SUCCESS
                && ObReferenceObjectByHandle(
                    handle,
                    0,
                    null(),
                    0,
                    &raw mut object,
                    &raw mut information,
                ) == STATUS_SUCCESS
        };
        if !answered {
            return Err("a handle was not described");
        }
        // SAFETY: the reference `ObReferenceObjectByHandle` just took.
        unsafe { ObfDereferenceObject(object) };
        if information[0] != basic[0] {
            return Err("two descriptions of one handle differ");
        }
        Ok((audit, information[0]))
    }

    /// The handle an `ACCESS_STATE` with `GenerateOnClose` is opened with is
    /// audited when it closes, and so is every copy of it, whatever is asked
    /// of the copy; no other handle is. Windows shows the same as bit 2 of
    /// the handle's attributes.
    pub(super) fn audit_on_close() -> Result<(), &'static str> {
        const SAME_ACCESS: u32 = 2;
        const SAME_ACCESS_AND_ATTRIBUTES: u32 = 6;
        let this_process = Handle::from_u64(u64::MAX);
        let mut plain = Handle::NULL;
        // SAFETY: the handle is written to this stack.
        if unsafe { NtCreateEvent(&raw mut plain, 0x001F_0003, null(), 0, 0) } != STATUS_SUCCESS {
            return Err("no event");
        }
        let mut opened = [plain, Handle::NULL, Handle::NULL, Handle::NULL];
        let verdict = (|| {
            if audited(plain)? != (0, 0) {
                return Err("a plain handle is audited");
            }
            let mut object = core::ptr::null_mut();
            // SAFETY: the object is written to this stack.
            let status = unsafe {
                ObReferenceObjectByHandle(
                    plain,
                    0,
                    null(),
                    0,
                    &raw mut object,
                    core::ptr::null_mut(),
                )
            };
            expect("reference", status, STATUS_SUCCESS)?;
            // SAFETY: an `ACCESS_STATE` is integers and pointers that may be null.
            let mut state: nk_ntabi::se::ACCESS_STATE = unsafe { core::mem::zeroed() };
            state.GenerateOnClose = 1;
            // SAFETY: `object` is referenced; the rest is on this stack.
            let status = unsafe {
                ObOpenObjectByPointer(
                    object,
                    0,
                    (&raw mut state).cast(),
                    0x001F_0003,
                    null(),
                    0,
                    &raw mut opened[1],
                )
            };
            // SAFETY: the reference taken above.
            unsafe { ObfDereferenceObject(object) };
            expect("open with an access state", status, STATUS_SUCCESS)?;
            if audited(opened[1])? != (1, 4) {
                return Err("GenerateOnClose is not in the handle");
            }
            for (at, options) in [(2, SAME_ACCESS), (3, SAME_ACCESS_AND_ATTRIBUTES)] {
                // SAFETY: the handle is written to this stack.
                let status = unsafe {
                    NtDuplicateObject(
                        this_process,
                        opened[1],
                        this_process,
                        &raw mut opened[at],
                        0,
                        0,
                        options,
                    )
                };
                expect("duplicate", status, STATUS_SUCCESS)?;
                if audited(opened[at])? != (1, 4) {
                    return Err("a copy of an audited handle is not audited");
                }
            }
            for (wanted, seen) in [([1, 0], 6), ([0, 1], 5), ([0, 0], 4)] {
                expect("flags", set(opened[1], FLAGS, &wanted, 2), STATUS_SUCCESS)?;
                if audited(opened[1])? != (1, seen) {
                    return Err("setting a handle's flags changed its audit");
                }
            }
            let mut untouched = 0xEE;
            // SAFETY: a byte on this stack.
            let status = unsafe {
                ObQueryObjectAuditingByHandle(Handle::from_u64(0x7_7774), &raw mut untouched)
            };
            expect("audit of no handle", status, STATUS_INVALID_HANDLE)
        })();
        let _ = set(opened[1], FLAGS, &[0, 0], 2);
        for handle in opened.into_iter().filter(|handle| !handle.is_null()) {
            let _ = NtClose(handle);
        }
        verdict
    }
}

/// Symbolic link services (`NtCreateSymbolicLinkObject`,
/// `NtOpenSymbolicLinkObject`, `NtQuerySymbolicLinkObject`,
/// `NtSetInformationSymbolicLink`), `OBJ_INHERIT | OBJ_EXCLUSIVE`,
/// `InvalidAttributes`, `NtQueryDirectoryObject` `STATUS_MORE_ENTRIES`, and
/// `OBJ_CASE_INSENSITIVE` enforcement.
mod symlinks_and_attributes {
    use crate::syscall::nt::{
        NtAllocateReserveObject, NtClose, NtCreateDirectoryObject, NtCreateEvent,
        NtCreateIoCompletion, NtCreateMutant, NtCreateSection, NtCreateSemaphore,
        NtCreateSymbolicLinkObject, NtCreateTimer, NtOpenDirectoryObject, NtOpenEvent,
        NtOpenSymbolicLinkObject, NtQueryDirectoryObject, NtQuerySymbolicLinkObject,
        NtSetInformationSymbolicLink,
    };
    use alloc::vec::Vec;
    use core::ptr::{null, null_mut};
    use nk_ntabi::io::UNICODE_STRING;
    use nk_ntabi::ob::{
        Handle, OBJ_CASE_INSENSITIVE, OBJ_EXCLUSIVE, OBJ_INHERIT, OBJ_OPENIF, OBJ_OPENLINK,
        OBJ_PERMANENT, OBJECT_ATTRIBUTES,
    };
    use nk_ntabi::status::{
        NTSTATUS, STATUS_ACCESS_DENIED, STATUS_ACCESS_VIOLATION, STATUS_BUFFER_TOO_SMALL,
        STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_INVALID_INFO_CLASS,
        STATUS_INVALID_PARAMETER, STATUS_MORE_ENTRIES, STATUS_OBJECT_NAME_INVALID,
        STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH, STATUS_SUCCESS,
    };

    const SYMLINK_ALL_ACCESS: u32 = 0x000F_0001;
    const DIR_ALL_ACCESS: u32 = 0x000F_000F;
    const EVENT_ALL_ACCESS: u32 = 0x001F_0003;

    fn expect(what: &'static str, got: NTSTATUS, want: NTSTATUS) -> Result<(), &'static str> {
        if got == want { Ok(()) } else { Err(what) }
    }

    fn oa(name: Option<&UNICODE_STRING>, attrs: u32) -> OBJECT_ATTRIBUTES {
        OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: null_mut(),
            ObjectName: name.map_or(null(), core::ptr::from_ref),
            Attributes: attrs,
            SecurityDescriptor: null_mut(),
            SecurityQualityOfService: null_mut(),
        }
    }

    fn us_of(buf: &[u16], max_len: u16) -> UNICODE_STRING {
        UNICODE_STRING {
            Length: (buf.len() * 2) as u16,
            MaximumLength: max_len,
            Buffer: buf.as_ptr().cast_mut(),
        }
    }

    pub(super) fn services() -> Result<(), &'static str> {
        symlinks()?;
        attributes_and_invalid()?;
        query_directory_more_entries()?;
        case_sensitivity()?;
        Ok(())
    }

    fn symlinks() -> Result<(), &'static str> {
        let mut h = Handle::NULL;
        let target_w: Vec<u16> = "\\Device\\Null".encode_utf16().collect();
        let target_us = us_of(&target_w, 64);

        // 1. Null ObjectAttributes -> STATUS_ACCESS_VIOLATION.
        // SAFETY: stack handle and target outlive the call.
        let st_create_null = unsafe {
            NtCreateSymbolicLinkObject(&raw mut h, SYMLINK_ALL_ACCESS, null(), &raw const target_us)
        };
        expect(
            "create symlink null OA",
            st_create_null,
            STATUS_ACCESS_VIOLATION,
        )?;
        // SAFETY: stack handle outlives the call.
        let st_open_null =
            unsafe { NtOpenSymbolicLinkObject(&raw mut h, SYMLINK_ALL_ACCESS, null()) };
        expect(
            "open symlink null OA",
            st_open_null,
            STATUS_ACCESS_VIOLATION,
        )?;

        // 2. Null LinkTarget -> STATUS_ACCESS_VIOLATION.
        let unnamed_oa = oa(None, 0);
        // SAFETY: stack locals outlive the call.
        let st_null_target = unsafe {
            NtCreateSymbolicLinkObject(
                &raw mut h,
                SYMLINK_ALL_ACCESS,
                &raw const unnamed_oa,
                null(),
            )
        };
        expect(
            "create symlink null target",
            st_null_target,
            STATUS_ACCESS_VIOLATION,
        )?;

        // 3. Target UNICODE_STRING count validation.
        let dummy_unit: u16 = 0;
        let bad_targets = [
            // Length 0, MaximumLength 0, non-null Buffer -> INVALID_PARAMETER.
            UNICODE_STRING {
                Length: 0,
                MaximumLength: 0,
                Buffer: (&raw const dummy_unit).cast_mut(),
            },
            // Length 0, MaximumLength 8, null Buffer -> INVALID_PARAMETER.
            UNICODE_STRING {
                Length: 0,
                MaximumLength: 8,
                Buffer: null_mut(),
            },
            // Odd Length -> INVALID_PARAMETER.
            UNICODE_STRING {
                Length: 3,
                MaximumLength: 8,
                Buffer: target_w.as_ptr().cast_mut(),
            },
            // Length > MaximumLength -> INVALID_PARAMETER.
            UNICODE_STRING {
                Length: 10,
                MaximumLength: 8,
                Buffer: target_w.as_ptr().cast_mut(),
            },
        ];
        for bad in &bad_targets {
            // SAFETY: stack locals outlive the call.
            let st = unsafe {
                NtCreateSymbolicLinkObject(
                    &raw mut h,
                    SYMLINK_ALL_ACCESS,
                    &raw const unnamed_oa,
                    core::ptr::from_ref(bad),
                )
            };
            expect("bad symlink target rejected", st, STATUS_INVALID_PARAMETER)?;
        }

        // 4. Unnamed symbolic link with empty target and non-zero MaximumLength.
        let empty_target = UNICODE_STRING {
            Length: 0,
            MaximumLength: 16,
            Buffer: (&raw const dummy_unit).cast_mut(),
        };
        let mut empty_h = Handle::NULL;
        // SAFETY: stack locals outlive the call.
        let st_empty = unsafe {
            NtCreateSymbolicLinkObject(
                &raw mut empty_h,
                SYMLINK_ALL_ACCESS,
                &raw const unnamed_oa,
                &raw const empty_target,
            )
        };
        expect(
            "unnamed symlink with empty target",
            st_empty,
            STATUS_SUCCESS,
        )?;
        let mut qbuf = [0xAAu16; 32];
        let mut q_small = UNICODE_STRING {
            Length: 0,
            MaximumLength: 8,
            Buffer: qbuf.as_mut_ptr(),
        };
        let mut ret_len = 0u32;
        // SAFETY: stack locals outlive the call.
        let st_q_small =
            unsafe { NtQuerySymbolicLinkObject(empty_h, &raw mut q_small, &raw mut ret_len) };
        let mut q_ok = UNICODE_STRING {
            Length: 0xFFFF,
            MaximumLength: 16,
            Buffer: qbuf.as_mut_ptr(),
        };
        let mut ret_len2 = 0u32;
        // SAFETY: stack locals outlive the call.
        let st_q_ok =
            unsafe { NtQuerySymbolicLinkObject(empty_h, &raw mut q_ok, &raw mut ret_len2) };
        let _ = NtClose(empty_h);
        expect(
            "query empty target too small",
            st_q_small,
            STATUS_BUFFER_TOO_SMALL,
        )?;
        if ret_len != 16 {
            return Err("query empty target returned wrong needed MaximumLength");
        }
        expect("query empty target ok", st_q_ok, STATUS_SUCCESS)?;
        if ret_len2 != 16 || q_ok.Length != 0 {
            return Err("query empty target returned wrong length or returned_length");
        }

        // 5. Named symlink preserving MaximumLength=64 + OBJ_OPENIF returns STATUS_SUCCESS.
        let link_name_w: Vec<u16> = "\\BaseNamedObjects\\NkP7Sym".encode_utf16().collect();
        let link_name_us = us_of(&link_name_w, (link_name_w.len() * 2) as u16);
        let named_oa = oa(Some(&link_name_us), OBJ_CASE_INSENSITIVE);
        let mut sym_h = Handle::NULL;
        // SAFETY: stack locals outlive the call.
        let st_named = unsafe {
            NtCreateSymbolicLinkObject(
                &raw mut sym_h,
                SYMLINK_ALL_ACCESS,
                &raw const named_oa,
                &raw const target_us,
            )
        };
        expect("create named symlink", st_named, STATUS_SUCCESS)?;

        let verdict = (|| {
            // Query with 26 bytes (fits 24-byte string + NUL, but < preserved MaximumLength 64).
            let mut q26 = UNICODE_STRING {
                Length: 0,
                MaximumLength: 26,
                Buffer: qbuf.as_mut_ptr(),
            };
            let mut needed = 0u32;
            // SAFETY: stack locals outlive the call.
            let st26 = unsafe { NtQuerySymbolicLinkObject(sym_h, &raw mut q26, &raw mut needed) };
            expect("query < stored max_len", st26, STATUS_BUFFER_TOO_SMALL)?;
            if needed != 64 {
                return Err("query did not return stored MaximumLength=64");
            }
            // Query with 64 bytes succeeds and returns Length=24, returned_length=64.
            let mut q64 = UNICODE_STRING {
                Length: 0,
                MaximumLength: 64,
                Buffer: qbuf.as_mut_ptr(),
            };
            let mut got_len = 0u32;
            // SAFETY: stack locals outlive the call.
            let st64 = unsafe { NtQuerySymbolicLinkObject(sym_h, &raw mut q64, &raw mut got_len) };
            expect("query == stored max_len", st64, STATUS_SUCCESS)?;
            if got_len != 64 || usize::from(q64.Length) != target_w.len() * 2 {
                return Err("query succeeded with wrong Length or ReturnedLength");
            }
            if qbuf[..target_w.len()] != target_w[..] {
                return Err("query copied wrong symlink target bytes");
            }

            // OBJ_OPENIF on existing symlink returns STATUS_SUCCESS (not OBJECT_NAME_EXISTS).
            let openif_oa = oa(Some(&link_name_us), OBJ_CASE_INSENSITIVE | OBJ_OPENIF);
            let mut sym_h2 = Handle::NULL;
            // SAFETY: stack locals outlive the call.
            let st_openif = unsafe {
                NtCreateSymbolicLinkObject(
                    &raw mut sym_h2,
                    SYMLINK_ALL_ACCESS,
                    &raw const openif_oa,
                    &raw const target_us,
                )
            };
            if st_openif == STATUS_SUCCESS {
                let _ = NtClose(sym_h2);
            }
            expect(
                "OBJ_OPENIF on existing symlink returns STATUS_SUCCESS",
                st_openif,
                STATUS_SUCCESS,
            )?;

            // NtSetInformationSymbolicLink: class 1
            // (SymbolicLinkGlobalInformation, any value), class 2 (SymbolicLinkAccessMask
            // enforced on traversal), length, unknown class, and type check.
            // (UserMode SYMBOLIC_LINK_SET handle-right enforcement is covered
            // in `user.hardening`.)
            let val: u32 = 0x1; // EVENT_QUERY_STATE
            let mut sym_set_h = Handle::NULL;
            // SAFETY: stack locals outlive the call.
            let st_open_set = unsafe {
                NtOpenSymbolicLinkObject(&raw mut sym_set_h, 0x000F_FFFF, &raw const openif_oa)
            };
            expect(
                "open symlink with SYMBOLIC_LINK_SET",
                st_open_set,
                STATUS_SUCCESS,
            )?;
            // SAFETY: stack value outlives the call.
            let st_c1 =
                unsafe { NtSetInformationSymbolicLink(sym_set_h, 1, (&raw const val).cast(), 4) };
            expect("set symlink class 1", st_c1, STATUS_SUCCESS)?;
            // Class 2 (SymbolicLinkAccessMask) -> STATUS_SUCCESS.
            // SAFETY: stack value outlives the call.
            let st_c2 =
                unsafe { NtSetInformationSymbolicLink(sym_set_h, 2, (&raw const val).cast(), 4) };
            expect("set symlink class 2", st_c2, STATUS_SUCCESS)?;
            for bad_len in [0u32, 2, 8] {
                let buf = [0u8; 8];
                // SAFETY: stack buffer covers `bad_len`.
                let st_bl = unsafe {
                    NtSetInformationSymbolicLink(sym_set_h, 2, buf.as_ptr().cast(), bad_len)
                };
                expect(
                    "set symlink wrong length",
                    st_bl,
                    STATUS_INFO_LENGTH_MISMATCH,
                )?;
            }
            for bad_class in [0u32, 3, 99] {
                // SAFETY: stack value outlives the call.
                let st_bc = unsafe {
                    NtSetInformationSymbolicLink(sym_set_h, bad_class, (&raw const val).cast(), 4)
                };
                expect(
                    "set symlink unknown class",
                    st_bc,
                    STATUS_INVALID_INFO_CLASS,
                )?;
            }
            let _ = NtClose(sym_set_h);
            // Enforce SymbolicLinkAccessMask on traversal: create event + symlink
            // pointing to it, set AccessMask = 0x1 (EVENT_QUERY_STATE), and verify
            // OBJ_FORCE_ACCESS_CHECK allows 0x1 and denies 0x2 / 0x3.
            {
                let cap_ev_w: Vec<u16> = "\\BaseNamedObjects\\NkP7CapEv".encode_utf16().collect();
                let cap_ev_us = us_of(&cap_ev_w, (cap_ev_w.len() * 2) as u16);
                let cap_ev_oa = oa(Some(&cap_ev_us), OBJ_CASE_INSENSITIVE);
                let mut cap_ev_h = Handle::NULL;
                // SAFETY: stack locals outlive the call.
                let st_cev = unsafe {
                    NtCreateEvent(
                        &raw mut cap_ev_h,
                        EVENT_ALL_ACCESS,
                        &raw const cap_ev_oa,
                        0,
                        0,
                    )
                };
                expect("create symlink-cap target event", st_cev, STATUS_SUCCESS)?;
                let cap_ln_w: Vec<u16> = "\\BaseNamedObjects\\NkP7CapLn".encode_utf16().collect();
                let cap_ln_us = us_of(&cap_ln_w, (cap_ln_w.len() * 2) as u16);
                let cap_ln_oa = oa(Some(&cap_ln_us), OBJ_CASE_INSENSITIVE);
                let mut cap_ln_h = Handle::NULL;
                // SAFETY: stack locals outlive the call.
                let st_cln = unsafe {
                    NtCreateSymbolicLinkObject(
                        &raw mut cap_ln_h,
                        0x000F_FFFF,
                        &raw const cap_ln_oa,
                        &raw const cap_ev_us,
                    )
                };
                let cap_res = (|| {
                    expect("create symlink-cap link", st_cln, STATUS_SUCCESS)?;
                    let mask: u32 = 0x1;
                    // SAFETY: stack value outlives the call.
                    let st_set = unsafe {
                        NtSetInformationSymbolicLink(cap_ln_h, 2, (&raw const mask).cast(), 4)
                    };
                    expect("set symlink access mask", st_set, STATUS_SUCCESS)?;
                    let force_oa = oa(
                        Some(&cap_ln_us),
                        OBJ_CASE_INSENSITIVE | nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK,
                    );
                    let mut h_ok = Handle::NULL;
                    // SAFETY: stack locals outlive the call.
                    let st_ok = unsafe { NtOpenEvent(&raw mut h_ok, 0x1, &raw const force_oa) };
                    if st_ok == STATUS_SUCCESS {
                        let _ = NtClose(h_ok);
                    }
                    expect(
                        "open via capped symlink with allowed 0x1",
                        st_ok,
                        STATUS_SUCCESS,
                    )?;
                    let mut h_deny = Handle::NULL;
                    // SAFETY: stack locals outlive the call.
                    let st_deny = unsafe { NtOpenEvent(&raw mut h_deny, 0x2, &raw const force_oa) };
                    if st_deny == STATUS_SUCCESS {
                        let _ = NtClose(h_deny);
                    }
                    expect(
                        "open via capped symlink with disallowed 0x2",
                        st_deny,
                        STATUS_ACCESS_DENIED,
                    )?;
                    // SAFETY: stack locals outlive the call.
                    let st_both = unsafe { NtOpenEvent(&raw mut h_deny, 0x3, &raw const force_oa) };
                    if st_both == STATUS_SUCCESS {
                        let _ = NtClose(h_deny);
                    }
                    expect(
                        "open via capped symlink with disallowed 0x3",
                        st_both,
                        STATUS_ACCESS_DENIED,
                    )?;
                    Ok(())
                })();
                if st_cln == STATUS_SUCCESS {
                    let _ = NtClose(cap_ln_h);
                }
                let _ = NtClose(cap_ev_h);
                cap_res?;
            }
            // Invalid handle -> STATUS_INVALID_HANDLE.
            // SAFETY: stack value outlives the call.
            let st_bad_h = unsafe {
                NtSetInformationSymbolicLink(
                    Handle::from_u64(0x7_7774),
                    2,
                    (&raw const val).cast(),
                    4,
                )
            };
            expect(
                "set symlink invalid handle",
                st_bad_h,
                STATUS_INVALID_HANDLE,
            )?;
            // Non-symlink handle (event) -> STATUS_OBJECT_TYPE_MISMATCH.
            let mut ev_h = Handle::NULL;
            // SAFETY: stack handle outlives the call.
            let _ = unsafe { NtCreateEvent(&raw mut ev_h, EVENT_ALL_ACCESS, null(), 0, 0) };
            // SAFETY: stack value outlives the call.
            let st_mismatch =
                unsafe { NtSetInformationSymbolicLink(ev_h, 1, (&raw const val).cast(), 4) };
            let _ = NtClose(ev_h);
            expect(
                "set symlink on event handle",
                st_mismatch,
                STATUS_OBJECT_TYPE_MISMATCH,
            )?;

            // Open through symlink whose target is NOT a full path -> STATUS_OBJECT_NAME_INVALID.
            let rel_name_w: Vec<u16> = "\\BaseNamedObjects\\NkP7RelSym".encode_utf16().collect();
            let rel_name_us = us_of(&rel_name_w, (rel_name_w.len() * 2) as u16);
            let rel_target_w: Vec<u16> = "Device\\Null".encode_utf16().collect();
            let rel_target_us = us_of(&rel_target_w, (rel_target_w.len() * 2) as u16);
            let rel_oa = oa(Some(&rel_name_us), OBJ_CASE_INSENSITIVE);
            let mut rel_h = Handle::NULL;
            // SAFETY: stack locals outlive the call.
            let st_rel = unsafe {
                NtCreateSymbolicLinkObject(
                    &raw mut rel_h,
                    SYMLINK_ALL_ACCESS,
                    &raw const rel_oa,
                    &raw const rel_target_us,
                )
            };
            expect("create relative-target symlink", st_rel, STATUS_SUCCESS)?;
            let mut opened = Handle::NULL;
            // SAFETY: stack locals outlive the call.
            let st_through =
                unsafe { NtOpenEvent(&raw mut opened, EVENT_ALL_ACCESS, &raw const rel_oa) };
            let _ = NtClose(rel_h);
            expect(
                "open through non-absolute symlink target",
                st_through,
                STATUS_OBJECT_NAME_INVALID,
            )?;
            Ok(())
        })();
        let _ = NtClose(sym_h);
        verdict
    }

    fn attributes_and_invalid() -> Result<(), &'static str> {
        let mut h = Handle::NULL;
        // 1. OBJ_INHERIT | OBJ_EXCLUSIVE rejected in capture_object_attributes.
        let both_oa = oa(None, OBJ_INHERIT | OBJ_EXCLUSIVE);
        // SAFETY: stack locals outlive the call.
        let st_ev_both =
            unsafe { NtCreateEvent(&raw mut h, EVENT_ALL_ACCESS, &raw const both_oa, 0, 0) };
        expect(
            "event OBJ_INHERIT|OBJ_EXCLUSIVE",
            st_ev_both,
            STATUS_INVALID_PARAMETER,
        )?;
        // SAFETY: stack locals outlive the call.
        let st_dir_both =
            unsafe { NtCreateDirectoryObject(&raw mut h, DIR_ALL_ACCESS, &raw const both_oa) };
        expect(
            "dir OBJ_INHERIT|OBJ_EXCLUSIVE",
            st_dir_both,
            STATUS_INVALID_PARAMETER,
        )?;

        // 2. InvalidAttributes enforced across types.
        let openlink_oa = oa(None, OBJ_OPENLINK);
        // SAFETY: stack locals outlive the call.
        let st_mut = unsafe { NtCreateMutant(&raw mut h, 0x001F_0001, &raw const openlink_oa, 0) };
        expect("mutant OBJ_OPENLINK", st_mut, STATUS_INVALID_PARAMETER)?;
        // SAFETY: stack locals outlive the call.
        let st_sem =
            unsafe { NtCreateSemaphore(&raw mut h, 0x001F_0003, &raw const openlink_oa, 0, 1) };
        expect("semaphore OBJ_OPENLINK", st_sem, STATUS_INVALID_PARAMETER)?;
        // SAFETY: stack locals outlive the call.
        let st_tmr = unsafe { NtCreateTimer(&raw mut h, 0x001F_0003, &raw const openlink_oa, 0) };
        expect("timer OBJ_OPENLINK", st_tmr, STATUS_INVALID_PARAMETER)?;
        let max_sz = 4096i64;
        // SAFETY: stack locals outlive the call.
        let st_sec = unsafe {
            NtCreateSection(
                &raw mut h,
                0x000F_001F,
                &raw const openlink_oa,
                &raw const max_sz,
                0x04,
                0x0800_0000,
                Handle::NULL,
            )
        };
        expect("section OBJ_OPENLINK", st_sec, STATUS_INVALID_PARAMETER)?;
        let target_w: Vec<u16> = "\\Device\\Null".encode_utf16().collect();
        let target_us = us_of(&target_w, (target_w.len() * 2) as u16);
        // SAFETY: stack locals outlive the call.
        let st_sym = unsafe {
            NtCreateSymbolicLinkObject(
                &raw mut h,
                SYMLINK_ALL_ACCESS,
                &raw const openlink_oa,
                &raw const target_us,
            )
        };
        expect("symlink OBJ_OPENLINK", st_sym, STATUS_INVALID_PARAMETER)?;
        // IoCompletion forbids OBJ_PERMANENT (0x10) and OBJ_OPENLINK (0x100).
        let perm_oa = oa(None, OBJ_PERMANENT);
        // SAFETY: stack locals outlive the call.
        let st_iocp =
            unsafe { NtCreateIoCompletion(&raw mut h, 0x001F_0003, &raw const perm_oa, 0) };
        expect("iocp OBJ_PERMANENT", st_iocp, STATUS_INVALID_PARAMETER)?;
        // Reserve objects forbid OBJ_PERMANENT | OBJ_EXCLUSIVE | OBJ_OPENIF (0xB0).
        for bad_attr in [OBJ_PERMANENT, OBJ_EXCLUSIVE, OBJ_OPENIF] {
            let bad_oa = oa(None, bad_attr);
            // SAFETY: stack locals outlive the call.
            let st_res = unsafe { NtAllocateReserveObject(&raw mut h, &raw const bad_oa, 0) };
            expect(
                "reserve object invalid attribute",
                st_res,
                STATUS_INVALID_PARAMETER,
            )?;
        }
        Ok(())
    }

    fn query_directory_more_entries() -> Result<(), &'static str> {
        let root_w: Vec<u16> = "\\".encode_utf16().collect();
        let root_us = us_of(&root_w, (root_w.len() * 2) as u16);
        let root_oa = oa(Some(&root_us), OBJ_CASE_INSENSITIVE);
        let mut dir_h = Handle::NULL;
        // SAFETY: stack locals outlive the call.
        let st_open = unsafe { NtOpenDirectoryObject(&raw mut dir_h, 0x0001, &raw const root_oa) };
        expect("open root dir for query", st_open, STATUS_SUCCESS)?;

        let mut tiny = [0u8; 16];
        let mut ctx = 0x1234u32;
        let mut ret_len = 0x5678u32;
        // Multi-entry with too-small buffer -> STATUS_MORE_ENTRIES, ret_len = 0, ctx unchanged.
        // SAFETY: stack buffers outlive the call.
        let st_multi = unsafe {
            NtQueryDirectoryObject(
                dir_h,
                tiny.as_mut_ptr().cast(),
                tiny.len() as u32,
                0, // return_single_entry = false
                1, // restart_scan = true
                &raw mut ctx,
                &raw mut ret_len,
            )
        };
        let mut ret_single = 0u32;
        let mut ctx_single = 0u32;
        // Single-entry with too-small buffer -> STATUS_BUFFER_TOO_SMALL, ret_single > 16.
        // SAFETY: stack buffers outlive the call.
        let st_single = unsafe {
            NtQueryDirectoryObject(
                dir_h,
                tiny.as_mut_ptr().cast(),
                tiny.len() as u32,
                1, // return_single_entry = true
                1, // restart_scan = true
                &raw mut ctx_single,
                &raw mut ret_single,
            )
        };
        let _ = NtClose(dir_h);

        expect(
            "query directory multi too small -> MORE_ENTRIES",
            st_multi,
            STATUS_MORE_ENTRIES,
        )?;
        if ret_len != 0 || ctx != 0x1234 {
            return Err("query directory multi too small mutated context or return_length");
        }
        expect(
            "query directory single too small -> BUFFER_TOO_SMALL",
            st_single,
            STATUS_BUFFER_TOO_SMALL,
        )?;
        if ret_single <= 16 {
            return Err("query directory single too small did not report needed bytes");
        }
        Ok(())
    }

    fn case_sensitivity() -> Result<(), &'static str> {
        let upper_w: Vec<u16> = "\\BaseNamedObjects\\NkP7Case".encode_utf16().collect();
        let lower_w: Vec<u16> = "\\BaseNamedObjects\\nkp7case".encode_utf16().collect();
        let upper_us = us_of(&upper_w, (upper_w.len() * 2) as u16);
        let lower_us = us_of(&lower_w, (lower_w.len() * 2) as u16);

        let exact_upper = oa(Some(&upper_us), 0);
        let exact_lower = oa(Some(&lower_us), 0);
        let ci_lower = oa(Some(&lower_us), OBJ_CASE_INSENSITIVE);

        let mut h_upper = Handle::NULL;
        // SAFETY: stack locals outlive the call.
        let st_upper = unsafe {
            NtCreateEvent(
                &raw mut h_upper,
                EVENT_ALL_ACCESS,
                &raw const exact_upper,
                0,
                0,
            )
        };
        expect("create exact-case event", st_upper, STATUS_SUCCESS)?;
        let verdict = (|| {
            // Case-sensitive open with mismatched case misses.
            let mut h_miss = Handle::NULL;
            // SAFETY: stack locals outlive the call.
            let st_miss =
                unsafe { NtOpenEvent(&raw mut h_miss, EVENT_ALL_ACCESS, &raw const exact_lower) };
            if st_miss == STATUS_SUCCESS {
                let _ = NtClose(h_miss);
            }
            expect(
                "case-sensitive open misses different case",
                st_miss,
                STATUS_OBJECT_NAME_NOT_FOUND,
            )?;

            // Case-insensitive open with mismatched case hits.
            let mut h_hit = Handle::NULL;
            // SAFETY: stack locals outlive the call.
            let st_hit =
                unsafe { NtOpenEvent(&raw mut h_hit, EVENT_ALL_ACCESS, &raw const ci_lower) };
            if st_hit == STATUS_SUCCESS {
                let _ = NtClose(h_hit);
            }
            expect(
                "case-insensitive open hits different case",
                st_hit,
                STATUS_SUCCESS,
            )?;

            // Exact-case create of differently-cased sibling coexists.
            let mut h_lower = Handle::NULL;
            // SAFETY: stack locals outlive the call.
            let st_coexist = unsafe {
                NtCreateEvent(
                    &raw mut h_lower,
                    EVENT_ALL_ACCESS,
                    &raw const exact_lower,
                    0,
                    0,
                )
            };
            if st_coexist == STATUS_SUCCESS {
                let _ = NtClose(h_lower);
            }
            expect(
                "exact-case differently-cased sibling coexists",
                st_coexist,
                STATUS_SUCCESS,
            )?;

            // OB_TYPE_CASE_INSENSITIVE types (Key, Directory, SymbolicLink)
            // match case-insensitively even when OBJ_CASE_INSENSITIVE is omitted
            // (verified on Windows 10 19045.2006).
            let reg_upper_w: Vec<u16> = "\\REGISTRY\\MACHINE".encode_utf16().collect();
            let reg_upper_us = us_of(&reg_upper_w, (reg_upper_w.len() * 2) as u16);
            let reg_oa = oa(Some(&reg_upper_us), 0);
            let mut h_key = Handle::NULL;
            // SAFETY: stack locals outlive the call.
            let st_key = unsafe {
                crate::syscall::zw::ZwOpenKey(&raw mut h_key, 0x20019, &raw const reg_oa)
            };
            if st_key == STATUS_SUCCESS {
                let _ = NtClose(h_key);
            }
            expect(
                "ZwOpenKey(\\REGISTRY\\MACHINE, attrs=0) succeeds",
                st_key,
                STATUS_SUCCESS,
            )?;

            let dev_lower_w: Vec<u16> = "\\device".encode_utf16().collect();
            let dev_lower_us = us_of(&dev_lower_w, (dev_lower_w.len() * 2) as u16);
            let dev_oa = oa(Some(&dev_lower_us), 0);
            let mut h_dev = Handle::NULL;
            // SAFETY: stack locals outlive the call.
            let st_dev = unsafe { NtOpenDirectoryObject(&raw mut h_dev, 0x1, &raw const dev_oa) };
            if st_dev == STATUS_SUCCESS {
                let _ = NtClose(h_dev);
            }
            expect(
                "NtOpenDirectoryObject(\\device, attrs=0) succeeds",
                st_dev,
                STATUS_SUCCESS,
            )?;
            Ok(())
        })();
        let _ = NtClose(h_upper);
        verdict
    }
}
