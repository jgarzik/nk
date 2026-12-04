//! Executive miscellaneous NT system services: locale/UI language queries,
//! NLS/MUI section mapping, LUID allocation, boot serialization, hard errors,
//! and system shutdown (`ARCH-C4`, relocated from `ps::info`).

#![allow(non_snake_case)]

use crate::svc::capture::{self, CallerInBuf, CallerOut, CallerOutBuf};
use alloc::string::String;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;

/// `NtQueryDefaultLocale`: return en-US (`0x0409`).
pub fn query_default_locale(_user_profile: u8, default_locale_id: CallerOut<u32>) -> NTSTATUS {
    match default_locale_id.write(0x0409u32) {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtQueryDefaultUILanguage`: return en-US (`0x0409`).
pub fn query_default_ui_language(language_id: CallerOut<u16>) -> NTSTATUS {
    match language_id.write(0x0409u16) {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtSetDefaultLocale`: accept default locale setting (NK stays en-US).
pub extern "C" fn NtSetDefaultLocale(_user_profile: u8, _default_locale_id: u32) -> NTSTATUS {
    STATUS_SUCCESS
}

/// `NtSetDefaultUILanguage`: accept default UI language setting (NK stays en-US).
pub extern "C" fn NtSetDefaultUILanguage(_language_id: u16) -> NTSTATUS {
    STATUS_SUCCESS
}

/// `NtQueryInstallUILanguage`: return en-US (`0x0409`).
pub fn query_install_ui_language(language_id: CallerOut<u16>) -> NTSTATUS {
    match language_id.write(0x0409u16) {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtGetMUIRegistryInfo`: MUI language-pack registry info (none installed on NK,
/// causing `ntdll!LdrFindResource_U` to use each binary's built-in resources).
pub fn get_mui_registry_info(
    _flags: u32,
    data_size: CallerOut<u32>,
    _data: CallerOutBuf,
) -> NTSTATUS {
    let _ = data_size.write_opt(0u32);
    STATUS_OBJECT_NAME_NOT_FOUND
}

/// `NtIsUILanguageComitted`: report UI language committed.
pub extern "C" fn NtIsUILanguageComitted() -> NTSTATUS {
    STATUS_SUCCESS
}

/// `NtInitializeNlsFiles`: map `\SystemRoot\System32\locale.nls` read-only into
/// the calling process when present on disk, returning its base address, default
/// locale (`0x0409` en-US), and size; returns `STATUS_OBJECT_NAME_NOT_FOUND`
/// when `locale.nls` is absent so `ntdll` falls back to built-in tables.
pub fn initialize_nls_files(
    base_address: CallerOut<*mut c_void>,
    default_locale_id: CallerOut<u32>,
    default_casing_table_size: CallerOut<i64>,
) -> NTSTATUS {
    if let Err(st) = default_locale_id.write_opt(0x0409u32) {
        return st;
    }
    let me = crate::ps::process::PsGetCurrentProcess();
    // SAFETY: `me` is the current live `EPROCESS`.
    let (base, size) = match unsafe { crate::ps::sysdll::map_locale_nls_into(me) } {
        Ok(mapped) => mapped,
        Err(st) => return st,
    };
    if let Err(st) = base_address.write_opt(core::ptr::with_exposed_provenance_mut::<c_void>(
        base as usize,
    )) {
        return st;
    }
    if let Err(st) = default_casing_table_size.write_opt(size as i64) {
        return st;
    }
    STATUS_SUCCESS
}

/// `NtGetNlsSectionPtr`: map a read-only NLS section (code page `11`, sort
/// table `14`/`15`) into the calling process.
pub fn get_nls_section_ptr(
    nls_type: u32,
    code_page: u32,
    _context_data: CallerOutBuf,
    section_pointer: CallerOut<*mut c_void>,
    section_size: CallerOut<u32>,
) -> NTSTATUS {
    let me = crate::ps::process::PsGetCurrentProcess();
    // SAFETY: `me` is the current live `EPROCESS`.
    let (base, size) =
        match unsafe { crate::ps::sysdll::map_nls_section_into(me, nls_type, code_page) } {
            Ok(mapped) => mapped,
            Err(st) => return st,
        };
    if let Err(st) = section_pointer.write_opt(core::ptr::with_exposed_provenance_mut::<c_void>(
        base as usize,
    )) {
        return st;
    }
    if let Err(st) = section_size.write_opt(size) {
        return st;
    }
    STATUS_SUCCESS
}

/// `NtApphelpCacheControl`: shim cache query (no shims cached on NK).
pub extern "C" fn NtApphelpCacheControl(_command: u32, _data: *mut c_void) -> NTSTATUS {
    STATUS_NOT_FOUND
}

/// `NtSerializeBoot`: synchronize native boot-time tools (`autochk.exe`).
pub extern "C" fn NtSerializeBoot() -> NTSTATUS {
    STATUS_SUCCESS
}

/// `NtAllocateLocallyUniqueId`: allocate a fresh monotonic `LUID`.
pub fn allocate_locally_unique_id(luid: CallerOut<u64>) -> NTSTATUS {
    let id = crate::se::token::allocate_luid();
    match luid.write(id) {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtVdmControl`: 16-bit VDM subsystem is unsupported on x86-64 Windows.
pub extern "C" fn NtVdmControl(_service: u32, _service_data: *mut c_void) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

/// `NtShutdownSystem`: require `SeShutdownPrivilege` for user-mode callers,
/// flush dirty cache pages, and in OS-boot mode perform the requested shutdown
/// action (`0 = ShutdownNoReboot` halt, `1 = ShutdownReboot` reset,
/// `2 = ShutdownPowerOff` power off).
pub extern "C" fn NtShutdownSystem(action: u32) -> NTSTATUS {
    if action > 2 {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = capture::mode();
    if capture::is_user(mode) {
        let priv_luid = nk_ntabi::se::LUID {
            LowPart: nk_se::token::SE_SHUTDOWN_PRIVILEGE as u32,
            HighPart: 0,
        };
        if crate::se::access::SeSinglePrivilegeCheck(priv_luid, mode) == 0 {
            return STATUS_PRIVILEGE_NOT_HELD;
        }
    }
    crate::cc::lazy::shutdown_flush();
    if crate::os_boot_active() {
        crate::io::shutdown::shutdown_system();
        kprintln!("NK-OS-BOOT shutdown={action}");
        match action {
            0 => crate::kd::halt(),
            1 => crate::hal::reboot_or_halt(),
            _ => crate::hal::power_off_or_halt(),
        }
    }
    STATUS_SUCCESS
}

/// `NtRaiseHardError`: native-subsystem hard-error notification (no CSRSS
/// hard-error port exists, so returns `ResponseNotHandled = 6`).
#[allow(clippy::too_many_arguments)]
pub fn raise_hard_error(
    error_status: NTSTATUS,
    number_of_parameters: u32,
    unicode_string_parameter_mask: u32,
    parameters: CallerInBuf,
    _valid_response_options: u32,
    response: CallerOut<u32>,
) -> NTSTATUS {
    const RESPONSE_NOT_HANDLED: u32 = 6;
    let mut ps = [0usize; 4];
    for (i, slot) in ps
        .iter_mut()
        .enumerate()
        .take((number_of_parameters as usize).min(4))
    {
        if !parameters.is_null() {
            *slot = parameters
                .read_at::<usize>(i * size_of::<usize>())
                .unwrap_or(0);
        }
    }
    let msg_str = if (unicode_string_parameter_mask & 1) != 0 && ps[0] != 0 {
        // SAFETY: `unicode_string_parameter_mask` bit 0 designates `ps[0]` as a
        // caller `*const UNICODE_STRING`; `capture_unicode_string` probes/fault-copies.
        unsafe {
            capture::CallerIn::<UNICODE_STRING>::new(
                core::ptr::with_exposed_provenance(ps[0]),
                parameters.mode(),
            )
        }
        .capture_unicode_string()
        .ok()
        .map(|u| {
            let capped = &u[..u.len().min(256)];
            String::from_utf16_lossy(capped)
        })
    } else if ps[0] != 0 && error_status as u32 == 0xC000_021A {
        // `STATUS_SYSTEM_PROCESS_TERMINATED` passes an `ANSI_STRING*` in `p0`.
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct AnsiStr {
            length: u16,
            max_length: u16,
            _pad: u32,
            buffer: *const u8,
        }
        crate::impl_pod_struct!(AnsiStr {
            length: u16,
            max_length: u16,
            _pad: u32,
            buffer: *const u8,
        });
        // SAFETY: `STATUS_SYSTEM_PROCESS_TERMINATED` passes `*const ANSI_STRING`
        // in `ps[0]`; `capture` probes and fault-copies for `UserMode`.
        unsafe {
            capture::CallerIn::<AnsiStr>::new(
                core::ptr::with_exposed_provenance(ps[0]),
                parameters.mode(),
            )
        }
        .capture()
        .ok()
        .and_then(|s| {
            let n = usize::from(s.length).min(256);
            // SAFETY: `s.length` (`n`) and `s.buffer` come from the single
            // captured `AnsiStr` snapshot `s` (`SVC-4`).
            unsafe { s.nested_in_buf(s.buffer, n) }
                .capture_bytes(n)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
        })
    } else {
        None
    };
    kprintln!(
        "ex: NtRaiseHardError status={:#010x} nparams={} p0={:#x} p1={:#x} p2={:#x} p3={:#x} msg={:?}",
        error_status as u32,
        number_of_parameters,
        ps[0],
        ps[1],
        ps[2],
        ps[3],
        msg_str.as_deref().unwrap_or("")
    );
    if let Err(st) = response.write_opt(RESPONSE_NOT_HANDLED) {
        return st;
    }
    STATUS_SUCCESS
}
