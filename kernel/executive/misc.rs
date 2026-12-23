//! Executive miscellaneous kernel helpers: locale/UI language, NLS section
//! mapping, boot serialization, hard-error logging, and system shutdown
//! (`ARCH-C4`, relocated from `ps::info`).

#![deny(unsafe_code)]
#![allow(non_snake_case)]

use crate::syscall::capture::Requestor;
use nk_ntabi::status::*;

/// The UI language Windows was installed in, as NK answers it: en-US.
pub(super) const INSTALL_UI_LANGUAGE: u16 = 0x0409;

/// Core implementation of `NtFlushInstallUILanguage`.
pub(super) fn flush_install_ui_language(rq: &Requestor<'_>, install_ui_language: u16) -> NtResult {
    if !rq.has_privilege(nk_security::token::SE_TCB_PRIVILEGE) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    if install_ui_language != INSTALL_UI_LANGUAGE {
        return Err(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL));
    }
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `NtInitializeNlsFiles`: map `locale.nls` into the
/// calling process, returning `(base, size)`.
pub(super) fn initialize_nls_files_core() -> Result<(u64, usize), NtError> {
    let me = crate::process::process::CurrentProcess::get()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?
        .reference();
    crate::process::sysdll::map_locale_nls_into(&me)
}

/// Core implementation of `NtGetNlsSectionPtr`: map a read-only NLS section
/// into the calling process, returning `(base, size)`.
pub(super) fn get_nls_section_ptr_core(
    nls_type: u32,
    code_page: u32,
) -> Result<(u64, u32), NtError> {
    let me = crate::process::process::CurrentProcess::get()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?
        .reference();
    crate::process::sysdll::map_nls_section_into(&me, nls_type, code_page)
}

/// Core implementation of `NtShutdownSystem`: require `SeShutdownPrivilege`,
/// flush dirty cache pages, and in OS-boot mode perform the shutdown action.
pub(super) fn shutdown_system(rq: &Requestor<'_>, action: u32) -> NtResult {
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

/// Log a captured `NtRaiseHardError` notification.
pub(super) fn log_hard_error(
    error_status: NTSTATUS,
    number_of_parameters: u32,
    ps: [usize; 4],
    msg: Option<&str>,
) {
    kprintln!(
        "ex: NtRaiseHardError status={:#010x} nparams={} p0={:#x} p1={:#x} p2={:#x} p3={:#x} msg={:?}",
        error_status.cast_unsigned(),
        number_of_parameters,
        ps[0],
        ps[1],
        ps[2],
        ps[3],
        msg.unwrap_or("")
    );
}
