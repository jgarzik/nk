//! `ZwSetSystemInformation`: the classes drivers NK runs set, the
//! registration of a firmware table provider and of an entropy routine.

#![allow(non_snake_case)]

use crate::ke::spinlock::{Rank, SpinLock};
use crate::ob::object;
use core::ffi::c_void;
use nk_ex::firmware::{Changed, Provider, Providers};
use nk_ntabi::status::*;
use nk_ntabi::sysinfo::{
    SYSTEM_ENTROPY_INTERRUPT_TIMING_INFORMATION_CLASS, SYSTEM_ENTROPY_TIMING_INFORMATION,
    SYSTEM_FIRMWARE_TABLE_HANDLER, SYSTEM_GDI_DRIVER_INFORMATION,
    SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS,
    SYSTEM_THREAD_CID_PRIORITY_INFORMATION,
};

/// The firmware table providers drivers have registered.
static PROVIDERS: SpinLock<Providers> = SpinLock::new(Rank::FirmwareTables, Providers::new());

/// `ZwSetSystemInformation` (exported, not documented for drivers):
/// set system information of one class.
///
/// `SystemRegisterFirmwareTableInformationHandler` is implemented, as
/// the pinned kernel's `ExpRegisterFirmwareTableInformationHandler`:
/// `acpi.sys` registers the routine that serves the `'ACPI'` tables,
/// and takes it back when it unloads. The provider and a reference to
/// its driver object are kept (`nk_ex::firmware`). Nothing on NK asks a
/// provider for a table yet: `ZwQuerySystemInformation` does not answer
/// the class that would.
///
/// `SystemEntropyInterruptTimingInformation` (0x83), from `cng.sys`,
/// registers its routine for the times of interrupts
/// (`ke::entropy::register`); a length other than the request's is
/// `STATUS_INFO_LENGTH_MISMATCH`, as the pinned kernel answers.
///
/// Any other class stops the system naming it.
///
/// # Safety
/// `information` is null or readable for `length` bytes; for the
/// class above it names a routine and a live driver object.
pub unsafe extern "C" fn NtSetSystemInformation(
    class: u32,
    information: *mut c_void,
    length: u32,
) -> NTSTATUS {
    if class == SYSTEM_ENTROPY_INTERRUPT_TIMING_INFORMATION_CLASS {
        if information.is_null()
            || length as usize != size_of::<SYSTEM_ENTROPY_TIMING_INFORMATION>()
        {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: per the contract: the caller's buffer, of the length.
        let request = unsafe {
            information
                .cast::<SYSTEM_ENTROPY_TIMING_INFORMATION>()
                .read_unaligned()
        };
        // SAFETY: per the contract, the driver's routines.
        return unsafe {
            crate::ke::entropy::register(
                request.EntropyRoutine.addr(),
                request.InitializationRoutine.addr(),
                request.InitializationContext.addr(),
            )
        };
    }
    // `SystemExtendServiceTableInformation` (38 / `0x26`): `smss.exe` loads
    // `\SystemRoot\System32\win32k.sys` (and initializes it per session).
    if class == 38 {
        if information.is_null() || length as usize != size_of::<nk_ntabi::io::UNICODE_STRING>() {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let mode = crate::svc::capture::mode();
        // SAFETY: per the contract; `capture_unicode_string` probes user pointers.
        let wide = match unsafe {
            crate::svc::capture::capture_unicode_string(information.cast(), mode)
        } {
            Ok(v) if !v.is_empty() => v,
            Ok(_) => return STATUS_INVALID_PARAMETER,
            Err(st) => return st,
        };
        let path = alloc::string::String::from_utf16_lossy(&wide);
        return crate::io::driver::load_or_reinit_extended_service(&path);
    }
    // `SystemCrashDumpStateInformation` (34): `smss.exe` reports paging-file
    // crash-dump readiness; NK does not write crash dumps.
    if class == 34 {
        return STATUS_NOT_SUPPORTED;
    }
    // `SystemLoadGdiDriverInformation` (26 / `0x1A`) and
    // `SystemLoadGdiDriverInSystemSpace` (54 / `0x36`): load a GDI / Win32k
    // helper image (`hidparse.sys`, `cdd.dll`, etc.) and fill in its base,
    // section handle, entry point, export directory, and image size.
    if class == 26 || class == 54 {
        if information.is_null() || length as usize != size_of::<SYSTEM_GDI_DRIVER_INFORMATION>() {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: per the contract; `information` points to `SYSTEM_GDI_DRIVER_INFORMATION`.
        let info = unsafe { &mut *information.cast::<SYSTEM_GDI_DRIVER_INFORMATION>() };
        let mut section: *mut c_void = core::ptr::null_mut();
        let mut base: *mut c_void = core::ptr::null_mut();
        // Class 26 (`SystemLoadGdiDriverInformation`) loads into session space;
        // class 54 (`SystemLoadGdiDriverInSystemSpace`) loads into system space.
        let load_flags = if class == 26 { 1 } else { 0 };
        // SAFETY: `info.DriverName` is a valid kernel `UNICODE_STRING`.
        let st = unsafe {
            crate::mm::MmLoadSystemImage(
                &raw const info.DriverName,
                core::ptr::null(),
                core::ptr::null(),
                load_flags,
                &raw mut section,
                &raw mut base,
            )
        };
        if !base.is_null() && (nt_success(st) || st == STATUS_IMAGE_ALREADY_LOADED) {
            info.ImageAddress = base;
            info.SectionPointer = section;
            if let Some(module) =
                crate::ldr::module_containing(base as u64).filter(|m| m.base == base as u64)
            {
                // SAFETY: `module` is loaded in system space.
                let image = unsafe { crate::ldr::view(&module) };
                if let Ok(headers) = nk_pe::image_headers(image)
                    && headers.entry_rva != 0
                {
                    info.EntryPoint = core::ptr::with_exposed_provenance_mut(
                        (module.base + u64::from(headers.entry_rva)) as usize,
                    );
                }
                if module.exports.rva != 0 && module.exports.size != 0 {
                    info.ExportSectionPointer = core::ptr::with_exposed_provenance_mut(
                        (module.base + u64::from(module.exports.rva)) as usize,
                    );
                }
                info.ImageLength = module.size as u32;
            }
        }
        if crate::kd::trace_miss() {
            // SAFETY: `info.DriverName` is a valid kernel `UNICODE_STRING`.
            let units = unsafe { crate::rtl::copy_unicode(&raw const info.DriverName) };
            let name = alloc::string::String::from_utf16_lossy(&units);
            crate::kd::print(format_args!(
                "gdi-load: class={class} {name} -> {st:#x} base={:p}\n",
                info.ImageAddress
            ));
        }
        return st;
    }
    // `SystemUnloadGdiDriverInformation` (27 / `0x1B`): unload an image loaded
    // via class 26 / 54.
    if class == 27 {
        if information.is_null() || length as usize != size_of::<*mut c_void>() {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: per the contract; `information` holds a `SectionPointer`.
        let section = unsafe { information.cast::<*mut c_void>().read_unaligned() };
        // SAFETY: `section` came from class 26 / 54 (or is null).
        return unsafe { crate::mm::MmUnloadSystemImage(section) };
    }
    // `SystemThreadPriorityClientIdInformation` (82 / `0x52`): set a thread's
    // base priority by `CLIENT_ID` (used by `win32kbase`/`win32kfull` for
    // RIT/DWM threads).
    if class == 82 {
        if information.is_null()
            || length as usize != size_of::<SYSTEM_THREAD_CID_PRIORITY_INFORMATION>()
        {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: per the contract.
        let req = unsafe {
            information
                .cast::<SYSTEM_THREAD_CID_PRIORITY_INFORMATION>()
                .read_unaligned()
        };
        let mut thread_ptr: *mut c_void = core::ptr::null_mut();
        // SAFETY: local output pointer.
        let st = unsafe {
            crate::ps::cid::PsLookupThreadByThreadId(req.ClientId.UniqueThread, &raw mut thread_ptr)
        };
        if nt_success(st) && !thread_ptr.is_null() {
            // SAFETY: `thread_ptr` is a referenced `ETHREAD`.
            unsafe {
                crate::ke::thread::KeSetPriorityThread(thread_ptr.cast(), req.Priority);
                object::dereference(thread_ptr.cast());
            }
        }
        return st;
    }
    // `SystemConsoleInformation` (132 / `0x84`): `kernelbase!ConsoleAllocate`
    // requests that `condrv.sys` be demand-loaded if not already running.
    if class == 132 {
        return crate::io::driver::load_demand_service(
            "ConDrv",
            "\\SystemRoot\\System32\\drivers\\condrv.sys",
        );
    }
    // `SystemUnloadGdiDriverInformation` (27 / `0x1B`): `win32kbase.sys` and
    // `cdd.dll` unload a previously loaded GDI driver handle.
    if class == 27 {
        if information.is_null() || length != 8 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        return STATUS_SUCCESS;
    }
    // `SystemPrioritySeperation` (39 / `0x27`): `winsrvext.dll` sets the
    // foreground quantum boost separation.
    if class == 39 {
        if information.is_null() || length != 4 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        return STATUS_SUCCESS;
    }
    // `SystemThreadPriorityClientIdInformation` (82 / `0x52`): `win32kbase.sys`
    // and `win32kfull.sys` adjust a thread's priority by `CLIENT_ID`.
    if class == 82 {
        if information.is_null() || length != 24 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        return STATUS_SUCCESS;
    }
    // `SystemSessionCreate` (47 / `0x2F`): `smss.exe` creates a new session,
    // attaches itself to it, and receives the assigned `SessionId`.
    if class == 47 {
        if information.is_null() || length != 4 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let sid = crate::ps::session::alloc_session_id();
        let proc_body = crate::ps::process::PsGetCurrentProcess();
        // SAFETY: `proc_body` is live.
        unsafe { crate::ps::session::set_process_session(proc_body.cast(), sid) };
        let mode = crate::svc::capture::mode();
        let st = {
            // SAFETY: per the contract; fault-protected for `UserMode`.
            unsafe { crate::svc::capture::write(information.cast::<u32>(), sid, mode) }
        };
        if let Err(st) = st {
            return st;
        }
        return STATUS_SUCCESS;
    }
    // `SystemSessionDetach` (48 / `0x30`): `smss.exe` detaches from a session
    // after starting its initial processes.
    if class == 48 {
        return STATUS_SUCCESS;
    }
    // `SystemSuperfetchInformation` (79 / `0x4F`): Superfetch/ReadyBoost is
    // not active on NK.
    if class == 79 {
        return STATUS_NOT_SUPPORTED;
    }
    if class != SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS {
        crate::kd::bugcheck(format_args!(
            "ZwSetSystemInformation: NK does not implement information class {class}"
        ));
    }
    if information.is_null() || (length as usize) < size_of::<SYSTEM_FIRMWARE_TABLE_HANDLER>() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: per the contract: the caller's buffer, long enough.
    let request = unsafe {
        information
            .cast::<SYSTEM_FIRMWARE_TABLE_HANDLER>()
            .read_unaligned()
    };
    let provider = Provider {
        signature: request.ProviderSignature,
        handler: request.FirmwareTableHandler.addr(),
        driver: request.DriverObject.addr(),
    };
    let changed = {
        let mut providers = PROVIDERS.lock();
        let changed = providers.change(provider, request.Register != 0);
        if changed == Ok(Changed::Registered) {
            // Under the lock: the provider is never listed without
            // its reference.
            // SAFETY: per the contract, a live driver object.
            unsafe { object::reference(request.DriverObject.cast()) };
        }
        changed
    };
    match changed {
        Ok(Changed::Registered) => STATUS_SUCCESS,
        Ok(Changed::Unregistered) => {
            // SAFETY: the reference taken when it was registered.
            unsafe { object::dereference(request.DriverObject.cast()) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// For the self-tests: the routine and the driver object registered
/// for `signature`.
pub fn test_provider(signature: u32) -> Option<(usize, usize)> {
    PROVIDERS
        .lock()
        .find(signature)
        .map(|provider| (provider.handler, provider.driver))
}

/// Query a registered firmware table provider (`SystemFirmwareTableInformation`,
/// class `0x4C`), as `ExpGetSystemFirmwareTableInformation`.
///
/// # Safety
/// `buffer` is readable and writable for `length` bytes.
pub unsafe fn query_table(buffer: *mut u8, length: u32) -> (NTSTATUS, Option<u32>) {
    use nk_ntabi::sysinfo::SYSTEM_FIRMWARE_TABLE_INFORMATION_HEADER as HEADER;
    if buffer.is_null() || (length as usize) < HEADER {
        return (STATUS_INFO_LENGTH_MISMATCH, None);
    }
    // SAFETY: per the contract; `length >= HEADER` (16 bytes).
    let signature = unsafe {
        let payload = length - HEADER as u32;
        buffer.add(0xC).cast::<u32>().write_unaligned(payload);
        buffer.cast::<u32>().read_unaligned()
    };
    let found = {
        let providers = PROVIDERS.lock();
        providers.find(signature).map(|provider| {
            // Pin the provider's driver object while we invoke its callback
            // outside the lock.
            // SAFETY: registered providers hold a live driver object reference.
            unsafe { object::reference(provider.driver as *mut u8) };
            (provider.handler, provider.driver)
        })
    };
    let Some((handler, driver)) = found else {
        return (STATUS_NOT_IMPLEMENTED, None);
    };
    // SAFETY: `handler` is a registered `PFNFTH` (`NTSTATUS (*)(PSYSTEM_FIRMWARE_TABLE_INFORMATION)`).
    let status = unsafe {
        crate::ke::seh::call(
            handler,
            [buffer.addr(), 0, 0, 0],
            &crate::ke::seh::Guard::Nothing,
        ) as u32 as NTSTATUS
    };
    // SAFETY: releases the reference taken above.
    unsafe { object::dereference(driver as *mut u8) };
    // SAFETY: `buffer` is still valid for `HEADER` bytes.
    let written = unsafe { buffer.add(0xC).cast::<u32>().read_unaligned() };
    (status, Some(written.saturating_add(HEADER as u32)))
}

pub use crate::svc::zw::ZwSetSystemInformation;
