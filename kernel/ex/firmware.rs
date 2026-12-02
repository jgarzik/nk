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
static PROVIDERS: SpinLock<Providers> = SpinLock::new(Rank::TableLeaf, Providers::new());

/// Require `privilege` when the caller is in `UserMode`.
fn require_privilege(luid: u64, mode: i8) -> Result<(), NTSTATUS> {
    if !crate::svc::capture::is_user(mode) {
        return Ok(());
    }
    let ok = crate::se::access::SeSinglePrivilegeCheck(
        nk_ntabi::se::LUID {
            LowPart: luid as u32,
            HighPart: (luid >> 32) as i32,
        },
        mode,
    );
    if ok == 0 {
        return Err(STATUS_PRIVILEGE_NOT_HELD);
    }
    Ok(())
}

/// `ZwSetSystemInformation` (exported, not documented for drivers):
/// set system information of one class.
///
/// Kernel-pointer classes (`0x83`, `26`, `27`, `54`, and firmware table
/// handler registration `0x4B`) are restricted to `KernelMode`. Privileged
/// user-mode classes (`38`, `39`, `47`, `48`, `82`) check the corresponding
/// Windows privilege and capture user buffers via `svc::capture`.
///
/// # Safety
/// `information` is null or readable/writable for `length` bytes matching
/// `PreviousMode`; for kernel-pointer classes it holds valid kernel pointers.
pub unsafe extern "C" fn NtSetSystemInformation(
    class: u32,
    information: *mut c_void,
    length: u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let is_user = crate::svc::capture::is_user(mode);

    if class == SYSTEM_ENTROPY_INTERRUPT_TIMING_INFORMATION_CLASS {
        if is_user {
            return STATUS_ACCESS_DENIED;
        }
        if information.is_null()
            || length as usize != size_of::<SYSTEM_ENTROPY_TIMING_INFORMATION>()
        {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: kernel-mode buffer of the exact structure length.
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
        if let Err(st) = require_privilege(nk_se::token::SE_LOAD_DRIVER_PRIVILEGE, mode) {
            return st;
        }
        if information.is_null() || length as usize != size_of::<nk_ntabi::io::UNICODE_STRING>() {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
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
    // `SystemLoadGdiDriverInSystemSpace` (54 / `0x36`): kernel-only GDI / Win32k
    // helper image loader (`hidparse.sys`, `cdd.dll`, etc.); writes raw kernel
    // image pointers back into `SYSTEM_GDI_DRIVER_INFORMATION`.
    if class == 26 || class == 54 {
        if is_user {
            return STATUS_ACCESS_DENIED;
        }
        if information.is_null() || length as usize != size_of::<SYSTEM_GDI_DRIVER_INFORMATION>() {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: kernel-mode buffer of `SYSTEM_GDI_DRIVER_INFORMATION`.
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
    // `SystemUnloadGdiDriverInformation` (27 / `0x1B`): kernel-only unload of
    // an image loaded via class 26 / 54.
    if class == 27 {
        if is_user {
            return STATUS_ACCESS_DENIED;
        }
        if information.is_null() || length as usize != size_of::<*mut c_void>() {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: kernel-mode buffer holds a `SectionPointer`.
        let section = unsafe { information.cast::<*mut c_void>().read_unaligned() };
        // SAFETY: `section` came from class 26 / 54 (or is null).
        return unsafe { crate::mm::MmUnloadSystemImage(section) };
    }
    // `SystemThreadPriorityClientIdInformation` (82 / `0x52`): set a thread's
    // base priority by `CLIENT_ID` (used by `win32kbase`/`win32kfull` and
    // privileged services).
    if class == 82 {
        if let Err(st) = require_privilege(nk_se::token::SE_INC_BASE_PRIORITY_PRIVILEGE, mode) {
            return st;
        }
        if information.is_null()
            || length as usize != size_of::<SYSTEM_THREAD_CID_PRIORITY_INFORMATION>()
        {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: fault-protected read of `SYSTEM_THREAD_CID_PRIORITY_INFORMATION`.
        let req = match unsafe {
            crate::svc::capture::read(
                information.cast::<SYSTEM_THREAD_CID_PRIORITY_INFORMATION>(),
                mode,
            )
        } {
            Ok(r) => r,
            Err(st) => return st,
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
    // `SystemPrioritySeperation` (39 / `0x27`): `winsrvext.dll` sets the
    // foreground quantum boost separation.
    if class == 39 {
        if let Err(st) = require_privilege(nk_se::token::SE_TCB_PRIVILEGE, mode) {
            return st;
        }
        if information.is_null() || length != 4 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: probe caller's 4-byte input buffer.
        if let Err(st) = unsafe { crate::svc::capture::read(information.cast::<u32>(), mode) } {
            return st;
        }
        return STATUS_SUCCESS;
    }
    // `SystemSessionCreate` (47 / `0x2F`): `smss.exe` creates a new session,
    // attaches itself to it, and receives the assigned `SessionId`.
    if class == 47 {
        if let Err(st) = require_privilege(nk_se::token::SE_TCB_PRIVILEGE, mode) {
            return st;
        }
        if information.is_null() || length != 4 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let sid = crate::ps::session::alloc_session_id();
        let proc_body = crate::ps::process::PsGetCurrentProcess();
        // SAFETY: `proc_body` is live.
        let assign_st = unsafe { crate::ps::session::set_process_session(proc_body.cast(), sid) };
        if !nk_ntabi::status::nt_success(assign_st) {
            return assign_st;
        }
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
    // after starting its initial processes, releasing its `process_refs` pin.
    if class == 48 {
        if let Err(st) = require_privilege(nk_se::token::SE_TCB_PRIVILEGE, mode) {
            return st;
        }
        let proc_body = crate::ps::process::PsGetCurrentProcess();
        if !proc_body.is_null() {
            // SAFETY: `proc_body` is live.
            unsafe { crate::ps::session::detach_process_session(proc_body.cast()) };
        }
        return STATUS_SUCCESS;
    }
    // `SystemSuperfetchInformation` (79 / `0x4F`): Superfetch/ReadyBoost is
    // not active on NK.
    if class == 79 {
        return STATUS_NOT_SUPPORTED;
    }
    if class != SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS {
        if is_user {
            if crate::kd::trace_miss() {
                crate::kd::print(format_args!(
                    "ex: NtSetSystemInformation(class={class}) unimplemented for user\n"
                ));
            }
            return STATUS_INVALID_INFO_CLASS;
        }
        crate::kd::bugcheck(format_args!(
            "ZwSetSystemInformation: NK does not implement information class {class}"
        ));
    }
    if is_user {
        return STATUS_ACCESS_DENIED;
    }
    if information.is_null() || (length as usize) < size_of::<SYSTEM_FIRMWARE_TABLE_HANDLER>() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: kernel-mode buffer, long enough.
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

/// SEH unwind cleanup for [`query_table`]: drop the driver reference held across
/// the firmware-table callback if the provider raises an exception.
///
/// # Safety
/// `context` is the `driver` `OBJECT` body pointer referenced before `seh::call`.
unsafe fn query_table_unwind(context: *mut c_void) {
    // SAFETY: releases the driver reference taken in `query_table`.
    unsafe { object::dereference(context.cast()) };
}

#[cfg(feature = "selftest")]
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
            &crate::ke::seh::Guard::Undo {
                undo: query_table_unwind,
                context: core::ptr::with_exposed_provenance_mut(driver),
            },
        ) as u32 as NTSTATUS
    };
    // SAFETY: releases the reference taken above.
    unsafe { object::dereference(driver as *mut u8) };
    // SAFETY: `buffer` is still valid for `HEADER` bytes.
    let written = unsafe { buffer.add(0xC).cast::<u32>().read_unaligned() };
    (status, Some(written.saturating_add(HEADER as u32)))
}

/// [`ExGetSystemFirmwareTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-exgetsystemfirmwaretable):
/// query a firmware table (ACPI / SMBIOS / registered provider) into
/// `table_buffer[..buffer_length]` (`spaceport.sys`).
///
/// # Safety
/// `table_buffer` is null or writable for `buffer_length` bytes;
/// `return_length` is null or writable.
pub unsafe extern "C" fn ExGetSystemFirmwareTable(
    provider_signature: u32,
    table_id: u32,
    table_buffer: *mut c_void,
    buffer_length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    use nk_ntabi::sysinfo::SYSTEM_FIRMWARE_TABLE_INFORMATION_HEADER as HEADER;
    const MAX_FIRMWARE_TABLE_BYTES: usize = 64 * 1024 * 1024;
    let Some(total) = HEADER.checked_add(buffer_length as usize) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(total_u32) = u32::try_from(total) else {
        return STATUS_INVALID_PARAMETER;
    };
    if total > MAX_FIRMWARE_TABLE_BYTES {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let mut scratch = alloc::vec::Vec::new();
    if scratch.try_reserve_exact(total).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    scratch.resize(total, 0u8);
    // `SYSTEM_FIRMWARE_TABLE_INFORMATION`: ProviderSignature(0), Action=1(4), TableID(8), TableBufferLength(12).
    scratch[0..4].copy_from_slice(&provider_signature.to_le_bytes());
    scratch[4..8].copy_from_slice(&1u32.to_le_bytes());
    scratch[8..12].copy_from_slice(&table_id.to_le_bytes());
    scratch[12..16].copy_from_slice(&buffer_length.to_le_bytes());

    // SAFETY: `scratch` is a valid mutable buffer of `total` bytes.
    let (status, out_total) = unsafe { query_table(scratch.as_mut_ptr(), total_u32) };
    let payload_len = out_total
        .unwrap_or(HEADER as u32)
        .saturating_sub(HEADER as u32);
    if !return_length.is_null() {
        // SAFETY: per caller contract.
        unsafe { return_length.write_unaligned(payload_len) };
    }
    if status == STATUS_SUCCESS && !table_buffer.is_null() && payload_len > 0 {
        let copy_len = (payload_len as usize).min(buffer_length as usize);
        // SAFETY: `table_buffer` is writable for `buffer_length` bytes.
        unsafe {
            table_buffer
                .cast::<u8>()
                .copy_from_nonoverlapping(scratch.as_ptr().add(HEADER), copy_len);
        }
    }
    status
}

/// [`ExVerifySuite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exverifysuite):
/// check whether the running Windows product suite includes `suite_type`
/// (`sacdrv.sys`). Reports `TerminalServer` (`4`) and `SingleUserTS` (`8`),
/// matching workstation/WinPE (`KUSER_SHARED_DATA.SuiteMask = 0x110`).
pub extern "C" fn ExVerifySuite(suite_type: u32) -> u8 {
    // `TerminalServer` = 4 (`VER_SUITE_TERMINAL`), `SingleUserTS` = 8 (`VER_SUITE_SINGLEUSERTS`).
    u8::from(suite_type == 4 || suite_type == 8)
}

pub use crate::svc::zw::ZwSetSystemInformation;
