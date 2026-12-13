//! Executive miscellaneous NT system services: locale/UI language queries,
//! NLS/MUI section mapping, LUID allocation, boot serialization, hard errors,
//! and system shutdown (`ARCH-C4`, relocated from `ps::info`).

#![deny(unsafe_code)]
#![allow(non_snake_case)]

use crate::syscall::capture::{Requestor, Unsupported, UserInBuf, UserOut, UserOutBuf, UserVa};
use core::mem::size_of;
use nk_ntabi::status::*;

/// `NtQueryDefaultLocale`: return en-US (`0x0409`).
pub(crate) fn query_default_locale(
    _rq: &Requestor<'_>,
    _user_profile: u8,
    default_locale_id: UserOut<'_, u32>,
) -> NtResult {
    default_locale_id.write(0x0409u32)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQueryDefaultUILanguage`: return en-US (`0x0409`).
pub(crate) fn query_default_ui_language(
    _rq: &Requestor<'_>,
    language_id: UserOut<'_, u16>,
) -> NtResult {
    language_id.write(0x0409u16)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetDefaultLocale`: accept default locale setting (NK stays en-US).
pub(crate) fn set_default_locale(
    _rq: &Requestor<'_>,
    _user_profile: u8,
    _default_locale_id: u32,
) -> NtResult {
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetDefaultUILanguage`: accept default UI language setting (NK stays en-US).
pub(crate) fn set_default_ui_language(_rq: &Requestor<'_>, _language_id: u16) -> NtResult {
    Ok(NtSuccess::SUCCESS)
}

/// The UI language Windows was installed in, as NK answers it: en-US.
const INSTALL_UI_LANGUAGE: u16 = 0x0409;

/// `NtQueryInstallUILanguage`: return en-US (`0x0409`).
pub(crate) fn query_install_ui_language(
    _rq: &Requestor<'_>,
    language_id: UserOut<'_, u16>,
) -> NtResult {
    language_id.write(INSTALL_UI_LANGUAGE)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtFlushInstallUILanguage`: `winlogon.exe` confirms the install UI
/// language when it starts, and gives up its start if it cannot.
///
/// As Windows 10 answers it: a user-mode caller without `SeTcbPrivilege`
/// is refused with `STATUS_ACCESS_DENIED`; the install UI language
/// succeeds, with the committed flag or without, and
/// `NtQueryInstallUILanguage` answers as before; a language that is not
/// installed fails with `STATUS_UNSUCCESSFUL`. NK's install UI language is
/// fixed, so there is nothing to store.
pub(crate) fn flush_install_ui_language(
    rq: &Requestor<'_>,
    install_ui_language: u16,
    _set_comitted_flag: u32,
) -> NtResult {
    if !rq.has_privilege(nk_security::token::SE_TCB_PRIVILEGE) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    if install_ui_language != INSTALL_UI_LANGUAGE {
        return Err(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL));
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtGetMUIRegistryInfo`: MUI language-pack registry info (none installed on NK,
/// causing `ntdll!LdrFindResource_U` to use each binary's built-in resources).
pub(crate) fn get_mui_registry_info(
    _rq: &Requestor<'_>,
    _flags: u32,
    data_size: UserOut<'_, u32>,
    data: UserOutBuf<'_>,
) -> NtResult {
    if !data_size.is_null() {
        let _initial_len = data.len_checked()?;
    }
    data_size.write_opt(0u32).ok();
    Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))
}

/// `NtIsUILanguageComitted`: report UI language committed.
pub(crate) fn is_ui_language_comitted(_rq: &Requestor<'_>) -> NtResult {
    Ok(NtSuccess::SUCCESS)
}

/// `NtInitializeNlsFiles`: map `\SystemRoot\System32\locale.nls` read-only into
/// the calling process when present on disk, returning its base address, default
/// locale (`0x0409` en-US), and size; returns `STATUS_OBJECT_NAME_NOT_FOUND`
/// when `locale.nls` is absent so `ntdll` falls back to built-in tables.
pub(crate) fn initialize_nls_files(
    _rq: &Requestor<'_>,
    base_address: UserOut<'_, UserVa>,
    default_locale_id: UserOut<'_, u32>,
    default_casing_table_size: UserOut<'_, i64>,
) -> NtResult {
    default_locale_id.write_opt(0x0409u32)?;
    let me = crate::process::process::CurrentProcess::get()
        .ok_or(STATUS_INVALID_PARAMETER)?
        .reference();
    let (base, size) = crate::process::sysdll::map_locale_nls_into(&me)?;
    base_address.write_opt(UserVa::from_u64(base))?;
    default_casing_table_size.write_opt(size as i64)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtGetNlsSectionPtr`: map a read-only NLS section (code page `11`, sort
/// table `14`/`15`) into the calling process.
pub(crate) fn get_nls_section_ptr(
    _rq: &Requestor<'_>,
    nls_type: u32,
    code_page: u32,
    context_data: UserVa,
    section_pointer: UserOut<'_, UserVa>,
    section_size: UserOut<'_, u32>,
) -> NtResult {
    context_data.ignore("NLS section mapping does not use caller context data");
    let me = crate::process::process::CurrentProcess::get()
        .ok_or(STATUS_INVALID_PARAMETER)?
        .reference();
    let (base, size) = crate::process::sysdll::map_nls_section_into(&me, nls_type, code_page)?;
    section_pointer.write_opt(UserVa::from_u64(base))?;
    section_size.write_opt(size)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtApphelpCacheControl`: shim cache query (no shims cached on NK).
pub(crate) fn apphelp_cache_control(
    _rq: &Requestor<'_>,
    _command: u32,
    data: Unsupported,
) -> NtResult {
    data.ignore("NK has no apphelp shim cache; always returns STATUS_NOT_FOUND");
    Err(nk_ntabi::nt_err!(STATUS_NOT_FOUND))
}

/// `NtSerializeBoot`: synchronize native boot-time tools (`autochk.exe`).
pub(crate) fn serialize_boot(_rq: &Requestor<'_>) -> NtResult {
    Ok(NtSuccess::SUCCESS)
}

/// `NtAllocateLocallyUniqueId`: allocate a fresh monotonic `LUID`.
pub(crate) fn allocate_locally_unique_id(_rq: &Requestor<'_>, luid: UserOut<'_, u64>) -> NtResult {
    let id = crate::security::token::allocate_luid();
    luid.write(id)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtVdmControl`: 16-bit VDM subsystem is unsupported on x86-64 Windows.
pub(crate) fn vdm_control(
    _rq: &Requestor<'_>,
    _service: u32,
    service_data: Unsupported,
) -> NtResult {
    service_data.ignore("16-bit VDM subsystem is unsupported; always returns STATUS_NOT_SUPPORTED");
    Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
}

/// `NtShutdownSystem`: require `SeShutdownPrivilege` for user-mode callers,
/// flush dirty cache pages, and in OS-boot mode perform the requested shutdown
/// action (`0 = ShutdownNoReboot` halt, `1 = ShutdownReboot` reset,
/// `2 = ShutdownPowerOff` power off).
pub(crate) fn shutdown_system(rq: &Requestor<'_>, action: u32) -> NtResult {
    if action > 2 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if !crate::security::access::check_privilege(rq, nk_security::token::SE_SHUTDOWN_PRIVILEGE) {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
    }
    crate::cache::lazy::shutdown_flush();
    if crate::os_boot_active() {
        crate::io::shutdown::shutdown_system();
        kprintln!("NK-OS-BOOT shutdown={action}");
        match action {
            0 => crate::debug::halt(),
            1 => crate::hal::reboot_or_halt(),
            _ => crate::hal::power_off_or_halt(),
        }
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtRaiseHardError`: native-subsystem hard-error notification (no CSRSS
/// hard-error port exists, so returns `ResponseNotHandled = 6`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn raise_hard_error<'s>(
    _rq: &'s Requestor<'s>,
    error_status: NTSTATUS,
    number_of_parameters: u32,
    unicode_string_parameter_mask: u32,
    parameters: UserInBuf<'s>,
    _valid_response_options: u32,
    response: UserOut<'s, u32>,
) -> NtResult {
    const RESPONSE_NOT_HANDLED: u32 = 6;
    let count = (number_of_parameters as usize).min(4);
    let (ps, msg_str) = if count > 0 && !parameters.is_null() {
        let byte_len = count * size_of::<usize>();
        match parameters.capture_buf_bytes(byte_len) {
            Ok(cap) => cap.capture_hard_error_params(
                number_of_parameters,
                unicode_string_parameter_mask,
                error_status,
            ),
            Err(_) => ([0usize; 4], None),
        }
    } else {
        ([0usize; 4], None)
    };
    kprintln!(
        "ex: NtRaiseHardError status={:#010x} nparams={} p0={:#x} p1={:#x} p2={:#x} p3={:#x} msg={:?}",
        error_status.cast_unsigned(),
        number_of_parameters,
        ps[0],
        ps[1],
        ps[2],
        ps[3],
        msg_str.as_deref().unwrap_or("")
    );
    response.write_opt(RESPONSE_NOT_HANDLED)?;
    Ok(NtSuccess::SUCCESS)
}
