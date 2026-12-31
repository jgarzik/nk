//! Executive system-service boundary adapters (`#![deny(unsafe_code)]` +
//! totality lints).
//!
//! All 52 `Nt*` services in the `executive` subsystem enter here, capture and
//! validate caller pointers through [`crate::syscall::capture`], and delegate
//! core operations to `super::*` using owned Rust values.

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![allow(non_snake_case)]

use super::locale;
use super::{firmware, license, misc, sysinfo, sysinfo_ex, tp, uuid, wnf};
use crate::io::completion::FileIoCompletionInformation;
use crate::syscall::capture::{
    Requestor, Unsupported, UserIn, UserInBuf, UserInOut, UserInOutBuf, UserMsgOut, UserOut,
    UserOutBuf, UserSelfDelimited, UserVa,
};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_ntabi::sysinfo::{
    SYSTEM_ENTROPY_INTERRUPT_TIMING_INFORMATION_CLASS, SYSTEM_ENTROPY_TIMING_INFORMATION,
    SYSTEM_FIRMWARE_TABLE_HANDLER, SYSTEM_GDI_DRIVER_INFORMATION,
    SYSTEM_INTERRUPT_STEERING_INFORMATION_CLASS, SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT,
    SYSTEM_LOGICAL_PROCESSOR_AND_GROUP_INFORMATION_CLASS,
    SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS,
    SYSTEM_THREAD_CID_PRIORITY_INFORMATION,
};

// ============================================================================
// License (1)
// ============================================================================

/// `NtQueryLicenseValue`.
pub(crate) fn query_license_value(
    _rq: &Requestor<'_>,
    name: UserIn<'_, UNICODE_STRING>,
    kind: UserOut<'_, u32>,
    mut data: UserOutBuf<'_>,
    data_size: u32,
    result_size: UserOut<'_, u32>,
) -> NtResult {
    if name.is_null() || result_size.is_null() || (data.is_null() && data_size != 0) {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if data_size > license::MAX_DATA {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    let name = name.capture_unicode_string()?;
    if name.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (val_kind, val_data) = license::lookup_license_value(&name)?;
    let len = u32::try_from(val_data.len()).unwrap_or(u32::MAX);
    kind.write_opt(val_kind)?;
    result_size.write(len)?;
    if len > data_size {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    if !data.is_null() {
        data.copy_from_slice(val_data)?;
    }
    Ok(NtSuccess::SUCCESS)
}

// ============================================================================
// System information (3)
// ============================================================================

/// `NtQuerySystemInformation`.
pub(crate) fn query_system_information(
    rq: &Requestor<'_>,
    class: u32,
    caller_buffer: UserInOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if rq.is_user() {
        caller_buffer.probe_read(length as usize, 1)?;
        if !return_length.is_null() {
            return_length.probe_read(1)?;
        }
    }
    const MAX_SYSINFO_LEN: u32 = 16 * 1024 * 1024;
    let buffer_orig_addr = caller_buffer.addr();
    let (mut staged_buf, mut caller_out) = if length > 0 {
        if rq.is_user() && length > MAX_SYSINFO_LEN {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        let (cap, out) = caller_buffer.capture_buf_for_write(length as usize)?;
        (Some(cap), out)
    } else {
        (None, caller_buffer.into_out())
    };
    let mut pid_out: Option<UserOutBuf<'_>> = None;
    let pid_req = if class == 88 {
        staged_buf
            .as_ref()
            .and_then(|c| c.open_process_id_image_name())
            .map(|(pid, max_len, dst)| {
                let is_null = dst.is_null();
                pid_out = Some(dst);
                (pid, max_len, is_null)
            })
    } else {
        None
    };
    let mut staged = staged_buf.take().map_or_else(Vec::new, |c| c.into_bytes());
    let (status, reported, write_len) = sysinfo::query_system_information_core(
        rq,
        class,
        length,
        buffer_orig_addr,
        &mut staged,
        pid_req,
        move |bytes| match pid_out.as_mut() {
            Some(dst) => dst.copy_from_slice(bytes),
            None => Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
        },
    )?;
    if write_len > 0 {
        let slice = staged
            .get(..write_len)
            .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
        caller_out.copy_from_slice(slice)?;
    }
    if let Some(reported) = reported {
        return_length.write_opt(reported)?;
    }
    NtSuccess::from_status(status)
}

/// `NtSetSystemInformation`.
pub(crate) fn set_system_information(
    rq: &Requestor<'_>,
    class: u32,
    information: UserInOutBuf<'_>,
    length: u32,
) -> NtResult {
    if class == SYSTEM_ENTROPY_INTERRUPT_TIMING_INFORMATION_CLASS {
        if rq.is_user() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        if information.is_null()
            || length as usize != size_of::<SYSTEM_ENTROPY_TIMING_INFORMATION>()
        {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let request = information.read::<SYSTEM_ENTROPY_TIMING_INFORMATION>()?;
        return sysinfo::set_entropy_timing_core(rq, request);
    }
    if class == 38 {
        sysinfo::check_set_privilege(crate::lib::security::token::SE_LOAD_DRIVER_PRIVILEGE, rq)?;
        if information.is_null() || length as usize != size_of::<UNICODE_STRING>() {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let wide = information.capture_unicode_string()?;
        return sysinfo::extend_service_table_core(&wide);
    }
    if class == 34 {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED));
    }
    if class == 26 || class == 54 {
        if rq.is_user() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        if information.is_null() || length as usize != size_of::<SYSTEM_GDI_DRIVER_INFORMATION>() {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let (driver_wide, mut out_buf) = information.capture_unicode_string_for_write()?;
        let (st, out_opt) = sysinfo::load_gdi_driver_core(rq, class, &driver_wide)?;
        if let Some(out) = out_opt {
            out_buf.write_at(
                offset_of!(SYSTEM_GDI_DRIVER_INFORMATION, ImageAddress),
                out.image_address.addr(),
            )?;
            out_buf.write_at(
                offset_of!(SYSTEM_GDI_DRIVER_INFORMATION, SectionPointer),
                out.section_pointer.addr(),
            )?;
            if let Some(ep) = out.entry_point {
                out_buf.write_at(
                    offset_of!(SYSTEM_GDI_DRIVER_INFORMATION, EntryPoint),
                    ep.addr(),
                )?;
            }
            if let Some(exp) = out.export_section_pointer {
                out_buf.write_at(
                    offset_of!(SYSTEM_GDI_DRIVER_INFORMATION, ExportSectionPointer),
                    exp.addr(),
                )?;
            }
            if let Some(img_len) = out.image_length {
                out_buf.write_at(
                    offset_of!(SYSTEM_GDI_DRIVER_INFORMATION, ImageLength),
                    img_len,
                )?;
            }
        }
        return NtSuccess::from_status(st);
    }
    if class == 27 {
        if rq.is_user() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        if information.is_null() || length as usize != size_of::<*mut c_void>() {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let section = information.read::<*mut c_void>()?;
        return sysinfo::unload_gdi_driver_core(rq, section.addr());
    }
    if class == 82 {
        sysinfo::check_set_privilege(
            crate::lib::security::token::SE_INC_BASE_PRIORITY_PRIVILEGE,
            rq,
        )?;
        if information.is_null()
            || length as usize != size_of::<SYSTEM_THREAD_CID_PRIORITY_INFORMATION>()
        {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let req = information.read::<SYSTEM_THREAD_CID_PRIORITY_INFORMATION>()?;
        return sysinfo::set_thread_priority_cid_core(req);
    }
    if class == 132 {
        return sysinfo::set_console_information_core(rq);
    }
    if class == 39 {
        sysinfo::check_set_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE, rq)?;
        if information.is_null() || length != 4 {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let _ = information.read::<u32>()?;
        return Ok(NtSuccess::SUCCESS);
    }
    if class == 47 {
        sysinfo::check_set_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE, rq)?;
        if information.is_null() || length != 4 {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let sid = sysinfo::session_create_core()?;
        information.into_out().write::<u32>(sid)?;
        return Ok(NtSuccess::SUCCESS);
    }
    if class == 48 {
        return sysinfo::session_detach_core(rq);
    }
    if class == 177 {
        return match length {
            0 => sysinfo::wer_start_core(rq, None),
            8 => {
                sysinfo::check_set_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE, rq)?;
                let handle = information.read::<Handle>()?;
                sysinfo::wer_start_core(rq, Some(handle))
            }
            _ => Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH)),
        };
    }
    if class == 24 || class == 56 || class == 79 {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED));
    }
    if class == 94 {
        sysinfo::check_set_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE, rq)?;
        if information.is_null() || length != 8 {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let [enable, disable] = information.read::<[u32; 2]>()?;
        crate::kcore::kuser::KuserShared::update_image_file_execution_options(enable, disable);
        return Ok(NtSuccess::SUCCESS);
    }
    if class == 107 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    if class == SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS {
        if rq.is_user() {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        if information.is_null() || (length as usize) < size_of::<SYSTEM_FIRMWARE_TABLE_HANDLER>() {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let request = information.read::<SYSTEM_FIRMWARE_TABLE_HANDLER>()?;
        return NtSuccess::from_status(firmware::register_provider(rq, request));
    }
    sysinfo::set_system_information_unhandled(rq, class)
}

fn fail_sysinfo_ex(
    return_length: UserOut<'_, u32>,
    status: NTSTATUS,
    length: Option<u32>,
) -> NtResult {
    if let Some(length) = length {
        return_length.write_opt(length)?;
    }
    NtSuccess::from_status(status)
}

/// `NtQuerySystemInformationEx`.
pub(crate) fn query_system_information_ex(
    rq: &Requestor<'_>,
    class: u32,
    input: UserInBuf<'_>,
    input_length: u32,
    mut output: UserOutBuf<'_>,
    output_length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    crate::lib::executive::sysinfo_ex::has_input(input.is_null(), input_length)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let outcome = match class {
        SYSTEM_LOGICAL_PROCESSOR_AND_GROUP_INFORMATION_CLASS => {
            if input_length < 4 {
                return fail_sysinfo_ex(return_length, STATUS_INVALID_PARAMETER, None);
            }
            let relationship = input.read::<u32>()?;
            sysinfo_ex::query_logical_processor_and_group(rq, relationship, output_length)
        }
        121 => {
            if input_length < 2 {
                return fail_sysinfo_ex(return_length, STATUS_INVALID_PARAMETER, None);
            }
            let node = input.read::<u16>()?;
            sysinfo_ex::query_node_distance(node, output_length)?
        }
        181 => {
            if input_length != 8 {
                return fail_sysinfo_ex(return_length, STATUS_INVALID_PARAMETER, None);
            }
            let process = input.read::<Handle>()?;
            sysinfo_ex::query_supported_architectures(process, output_length)
        }
        SYSTEM_INTERRUPT_STEERING_INFORMATION_CLASS if rq.is_user() => {
            return fail_sysinfo_ex(return_length, STATUS_ACCESS_DENIED, None);
        }
        SYSTEM_INTERRUPT_STEERING_INFORMATION_CLASS => {
            let whole =
                input_length as usize >= size_of::<SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT>();
            let question = if whole {
                Some(input.read::<SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT>()?)
            } else {
                None
            };
            sysinfo_ex::query_interrupt_steering(rq, question.as_ref(), input_length, output_length)
        }
        _ if rq.is_user() => return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
        _ => crate::debug::bugcheck(format_args!(
            "NtQuerySystemInformationEx: NK does not implement information class {class}"
        )),
    };
    match outcome {
        sysinfo_ex::SysInfoExOutcome::Bytes { bytes, reported } => {
            output.copy_from_slice(&bytes)?;
            return_length.write_opt(reported)?;
            Ok(NtSuccess::SUCCESS)
        }
        sysinfo_ex::SysInfoExOutcome::Architectures(entries) => {
            output.write(entries)?;
            return_length.write_opt(8u32)?;
            Ok(NtSuccess::SUCCESS)
        }
        sysinfo_ex::SysInfoExOutcome::Steering(steered) => {
            output.write::<u32>(steered)?;
            return_length.write_opt(4u32)?;
            Ok(NtSuccess::SUCCESS)
        }
        sysinfo_ex::SysInfoExOutcome::Fail { status, length } => {
            fail_sysinfo_ex(return_length, status, length)
        }
    }
}

// ============================================================================
// Miscellaneous executive services (16)
// ============================================================================

/// `NtQueryDefaultLocale`.
pub(crate) fn query_default_locale(
    _rq: &Requestor<'_>,
    user_profile: u8,
    default_locale_id: UserOut<'_, u32>,
) -> NtResult {
    let locale = if user_profile != 0 {
        locale::user()
    } else {
        locale::system()
    };
    default_locale_id.write(locale)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQueryDefaultUILanguage`.
pub(crate) fn query_default_ui_language(
    _rq: &Requestor<'_>,
    language_id: UserOut<'_, u16>,
) -> NtResult {
    language_id.write(locale::interface_language())?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetDefaultLocale`.
pub(crate) fn set_default_locale(
    _rq: &Requestor<'_>,
    user_profile: u8,
    default_locale_id: u32,
) -> NtResult {
    locale::set(user_profile != 0, default_locale_id)
}

/// `NtSetDefaultUILanguage`.
pub(crate) fn set_default_ui_language(_rq: &Requestor<'_>, language_id: u16) -> NtResult {
    locale::set_ui_language(language_id)
}

/// `NtQueryInstallUILanguage`.
pub(crate) fn query_install_ui_language(
    _rq: &Requestor<'_>,
    language_id: UserOut<'_, u16>,
) -> NtResult {
    language_id.write(locale::interface_language())?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtFlushInstallUILanguage`.
pub(crate) fn flush_install_ui_language(
    rq: &Requestor<'_>,
    install_ui_language: u32,
    _set_comitted_flag: u32,
) -> NtResult {
    locale::confirm(rq, install_ui_language)
}

/// `NtGetMUIRegistryInfo`. A call that only names `REFRESH` or
/// `OUT_OF_DATE` returns nothing.
pub(crate) fn get_mui_registry_info(
    _rq: &Requestor<'_>,
    flags: u32,
    data_size: UserOut<'_, u32>,
    mut data: UserOutBuf<'_>,
) -> NtResult {
    /// Return the information, which is also what no flag means.
    const RETURN: u32 = 1;
    /// Read the registry again.
    const REFRESH: u32 = 2;
    /// Let processes know that theirs is out of date.
    const OUT_OF_DATE: u32 = 8;
    if flags & !(RETURN | REFRESH | OUT_OF_DATE) != 0 || data_size.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let room = data.len_checked()?;
    if flags & RETURN == 0 && flags != 0 {
        if flags & REFRESH != 0 {
            locale::refresh(flags & OUT_OF_DATE != 0)?;
        } else if flags & OUT_OF_DATE != 0 {
            locale::mark_out_of_date()?;
        }
        return Ok(NtSuccess::SUCCESS);
    }
    if (room == 0) != data.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let info = locale::information()?;
    data_size.write(u32::try_from(info.len()).unwrap_or(u32::MAX))?;
    if room == 0 {
        return Ok(NtSuccess::SUCCESS);
    }
    if room < info.len() {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    data.copy_from_slice(&info)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtIsUILanguageComitted`.
pub(crate) fn is_ui_language_comitted(_rq: &Requestor<'_>) -> NtResult {
    Ok(NtSuccess::SUCCESS)
}

/// `NtInitializeNlsFiles`.
pub(crate) fn initialize_nls_files(
    _rq: &Requestor<'_>,
    base_address: UserOut<'_, UserVa>,
    default_locale_id: UserOut<'_, u32>,
    default_casing_table_size: UserOut<'_, i64>,
) -> NtResult {
    default_locale_id.write_opt(locale::system())?;
    let (base, size) = misc::initialize_nls_files_core()?;
    base_address.write_opt(UserVa::from_u64(base))?;
    default_casing_table_size.write_opt(size as i64)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtGetNlsSectionPtr`.
pub(crate) fn get_nls_section_ptr(
    _rq: &Requestor<'_>,
    nls_type: u32,
    code_page: u32,
    context_data: UserVa,
    section_pointer: UserOut<'_, UserVa>,
    section_size: UserOut<'_, u32>,
) -> NtResult {
    context_data.ignore("NLS section mapping does not use caller context data");
    let (base, size) = misc::get_nls_section_ptr_core(nls_type, code_page)?;
    section_pointer.write_opt(UserVa::from_u64(base))?;
    section_size.write_opt(size)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtApphelpCacheControl`.
pub(crate) fn apphelp_cache_control(
    _rq: &Requestor<'_>,
    _command: u32,
    data: Unsupported,
) -> NtResult {
    data.ignore("NK has no apphelp shim cache; always returns STATUS_NOT_FOUND");
    Err(nk_ntabi::nt_err!(STATUS_NOT_FOUND))
}

/// `NtSerializeBoot`.
pub(crate) fn serialize_boot(_rq: &Requestor<'_>) -> NtResult {
    Ok(NtSuccess::SUCCESS)
}

/// `NtAllocateLocallyUniqueId`.
pub(crate) fn allocate_locally_unique_id(_rq: &Requestor<'_>, luid: UserOut<'_, u64>) -> NtResult {
    let id = crate::security::token::allocate_luid();
    luid.write(id)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtVdmControl`.
pub(crate) fn vdm_control(
    _rq: &Requestor<'_>,
    _service: u32,
    service_data: Unsupported,
) -> NtResult {
    service_data.ignore("16-bit VDM subsystem is unsupported; always returns STATUS_NOT_SUPPORTED");
    Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
}

/// `NtShutdownSystem`.
pub(crate) fn shutdown_system(rq: &Requestor<'_>, action: u32) -> NtResult {
    misc::shutdown_system(rq, action)
}

/// `NtRaiseHardError`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn raise_hard_error<'s>(
    rq: &'s Requestor<'s>,
    error_status: NTSTATUS,
    number_of_parameters: u32,
    unicode_string_parameter_mask: u32,
    parameters: UserInBuf<'s>,
    valid_response_options: u32,
    response: UserOut<'s, u32>,
) -> NtResult {
    let mut error = super::harderror::judge(
        error_status,
        number_of_parameters,
        unicode_string_parameter_mask,
        !parameters.is_null(),
        valid_response_options,
    )?;
    response.probe_write(1)?;
    let strings = parameters.capture_hard_error(&mut error)?;
    let (outcome, answer) = super::harderror::raise(rq, &error, &strings);
    response.write(answer)?;
    outcome
}

// ============================================================================
// UUIDs (2)
// ============================================================================

/// `NtAllocateUuids`.
pub(crate) fn allocate_uuids(
    _rq: &Requestor<'_>,
    time_out: UserOut<'_, i64>,
    range_out: UserOut<'_, u32>,
    sequence_out: UserOut<'_, u32>,
    mut seed_out: UserOutBuf<'_>,
) -> NtResult {
    let (timestamp, sequence, node) = uuid::allocate_uuids_core();
    time_out.write_opt(timestamp as i64)?;
    range_out.write_opt(1u32)?;
    sequence_out.write_opt(u32::from(sequence))?;
    if !seed_out.is_null() {
        seed_out.copy_from_slice(&node)?;
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetUuidSeed`.
pub(crate) fn set_uuid_seed(rq: &Requestor<'_>, seed: UserInBuf<'_>) -> NtResult {
    uuid::check_uuid_seed_access(rq)?;
    if seed.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    let mut node = [0u8; 6];
    seed.copy_to_slice(&mut node)?;
    uuid::set_uuid_seed_core(node)
}

// ============================================================================
// WNF (10)
// ============================================================================

/// `NtQueryWnfStateData`.
pub(crate) fn query_wnf_state_data(
    rq: &Requestor<'_>,
    state_name: UserIn<'_, u64>,
    type_id: UserInBuf<'_>,
    explicit_scope: UserVa,
    change_stamp: UserOut<'_, u32>,
    mut buffer: UserOutBuf<'_>,
    buffer_size: UserOut<'_, u32>,
) -> NtResult {
    type_id.ignore("WNF query matches by state name without type-ID filtering");
    explicit_scope.ignore("WNF query scopes by caller process");
    if state_name.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let name = state_name.read()?;
    match wnf::query_wnf_state_data_core(rq, name)? {
        wnf::WnfQueryDataResult::Dynamic(stamp, data) => {
            change_stamp.write_opt(stamp)?;
            if !buffer_size.is_null() {
                let cap = buffer.len_checked()?;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "WNF payload is capped at MAX_WNF_DATA_SIZE (4 KiB)"
                )]
                buffer_size.write(data.len() as u32)?;
                if cap < data.len() {
                    return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
                }
                if !data.is_empty() && !buffer.is_null() {
                    buffer.copy_from_slice(&data)?;
                }
            }
            Ok(NtSuccess::SUCCESS)
        }
        wnf::WnfQueryDataResult::ListedEmpty => {
            change_stamp.write_opt(0)?;
            if !buffer_size.is_null() {
                buffer_size.write(0)?;
            }
            Ok(NtSuccess::SUCCESS)
        }
    }
}

/// `NtQueryWnfStateNameInformation`.
pub(crate) fn query_wnf_state_name_information(
    rq: &Requestor<'_>,
    state_name: UserIn<'_, u64>,
    name_info_class: u32,
    explicit_scope: UserVa,
    mut info_buffer: UserOutBuf<'_>,
    info_buffer_size: u32,
) -> NtResult {
    explicit_scope.ignore("WNF name-info query scopes by caller process");
    if state_name.is_null() || info_buffer.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if info_buffer_size < 4 {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    let name = state_name.read()?;
    let answer = wnf::query_wnf_state_name_information_core(rq, name, name_info_class)?;
    info_buffer.write::<u32>(answer)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCreateWnfStateName`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_wnf_state_name(
    _rq: &Requestor<'_>,
    state_name: UserOut<'_, u64>,
    name_lifetime: u32,
    data_scope: u32,
    _persist_data: u8,
    type_id: UserInBuf<'_>,
    maximum_state_size: u32,
    security_descriptor: UserSelfDelimited<'_>,
) -> NtResult {
    let sd = if security_descriptor.is_null() {
        None
    } else {
        Some(security_descriptor.capture_sd()?)
    };
    if state_name.is_null() || name_lifetime > wnf::WNF_LIFETIME_TEMPORARY || data_scope > 6 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let max_size = if maximum_state_size == 0 {
        wnf::MAX_WNF_DATA_SIZE
    } else if (maximum_state_size as usize) > wnf::MAX_WNF_DATA_SIZE {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    } else {
        maximum_state_size as usize
    };
    let tid = if type_id.is_null() {
        [0u8; 16]
    } else {
        type_id.read::<[u8; 16]>()?
    };
    wnf::create_wnf_state_name_core(name_lifetime, data_scope, max_size, tid, sd, |encoded| {
        state_name.write(encoded)
    })
}

/// `NtDeleteWnfStateName`.
pub(crate) fn delete_wnf_state_name(rq: &Requestor<'_>, state_name: UserIn<'_, u64>) -> NtResult {
    if state_name.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let name = state_name.read()?;
    wnf::delete_wnf_state_name_core(rq, name)
}

/// `NtUpdateWnfStateData`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn update_wnf_state_data(
    rq: &Requestor<'_>,
    state_name: UserIn<'_, u64>,
    buffer: UserInBuf<'_>,
    length: u32,
    type_id: UserInBuf<'_>,
    explicit_scope: UserVa,
    matching_change_stamp: u32,
    check_stamp: u32,
) -> NtResult {
    explicit_scope.ignore("WNF update scopes by caller process");
    if state_name.is_null()
        || (length as usize) > wnf::MAX_WNF_DATA_SIZE
        || (length > 0 && buffer.is_null())
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let name = state_name.read()?;
    let payload = if length == 0 {
        Vec::new()
    } else {
        buffer.capture_bytes(length as usize)?
    };
    let tid = if type_id.is_null() {
        None
    } else {
        Some(type_id.read::<[u8; 16]>()?)
    };
    wnf::update_wnf_state_data_core(rq, name, payload, tid, matching_change_stamp, check_stamp)
}

/// `NtDeleteWnfStateData`.
pub(crate) fn delete_wnf_state_data(
    rq: &Requestor<'_>,
    state_name: UserIn<'_, u64>,
    explicit_scope: UserVa,
) -> NtResult {
    explicit_scope.ignore("WNF delete scopes by caller process");
    if state_name.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let name = state_name.read()?;
    wnf::delete_wnf_state_data_core(rq, name)
}

/// `NtSubscribeWnfStateChange`.
pub(crate) fn subscribe_wnf_state_change(
    rq: &Requestor<'_>,
    state_name: UserIn<'_, u64>,
    change_stamp: u32,
    event_mask: u32,
    subscription_id: UserOut<'_, u64>,
) -> NtResult {
    if state_name.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let name = state_name.read()?;
    wnf::subscribe_wnf_state_change_core(rq, name, change_stamp, event_mask, move |sub_id| {
        subscription_id.write_opt(sub_id)
    })
}

/// `NtUnsubscribeWnfStateChange`.
pub(crate) fn unsubscribe_wnf_state_change(
    _rq: &Requestor<'_>,
    state_name: UserIn<'_, u64>,
) -> NtResult {
    if state_name.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let name = state_name.read()?;
    wnf::unsubscribe_wnf_state_change_core(name)
}

/// `NtGetCompleteWnfStateSubscription`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn get_complete_wnf_state_subscription(
    _rq: &Requestor<'_>,
    old_descriptor_state_name: UserIn<'_, u64>,
    old_subscription_id: UserIn<'_, u64>,
    _old_descriptor_event_mask: u32,
    _old_descriptor_status: u32,
    mut new_delivery_descriptor: UserOutBuf<'_>,
    descriptor_size: u32,
) -> NtResult {
    old_descriptor_state_name.ignore("WNF delivery ack clears pending bits on dequeue");
    old_subscription_id.ignore("WNF delivery ack clears pending bits on dequeue");
    if new_delivery_descriptor.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES));
    }
    if (descriptor_size as usize) < size_of::<wnf::WnfDeliveryDescriptor>() {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    wnf::get_complete_wnf_state_subscription_core(descriptor_size, |desc, data, fits| {
        new_delivery_descriptor.write(desc)?;
        if fits && !data.is_empty() {
            new_delivery_descriptor
                .write_slice_at(size_of::<wnf::WnfDeliveryDescriptor>(), data)?;
        }
        Ok(())
    })
}

/// `NtSetWnfProcessNotificationEvent`.
pub(crate) fn set_wnf_process_notification_event(
    rq: &Requestor<'_>,
    notification_event: Handle,
) -> NtResult {
    wnf::set_wnf_process_notification_event(rq, notification_event)
}

// ============================================================================
// Threadpool, timers, and WaitCompletionPacket (20)
// ============================================================================

/// `NtCreateWaitCompletionPacket`.
pub(crate) fn create_wait_completion_packet(
    rq: &Requestor<'_>,
    wcp_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let pending = tp::create_wait_completion_packet_core(rq, desired_access, oa)?;
    pending.publish_to(wcp_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtAssociateWaitCompletionPacket`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn associate_wait_completion_packet(
    rq: &Requestor<'_>,
    wcp_handle: Handle,
    iocp_handle: Handle,
    target_handle: Handle,
    key_context: UserVa,
    apc_context: UserVa,
    io_status: NTSTATUS,
    io_status_information: usize,
    already_signaled: UserOut<'_, u8>,
) -> NtResult {
    let signaled = tp::associate_wait_completion_packet_core(
        rq,
        wcp_handle,
        iocp_handle,
        target_handle,
        key_context,
        apc_context,
        io_status,
        io_status_information,
    )?;
    already_signaled.write_opt(u8::from(signaled))?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCancelWaitCompletionPacket`.
pub(crate) fn cancel_wait_completion_packet(
    rq: &Requestor<'_>,
    wcp_handle: Handle,
    remove_signaled_packet: u8,
) -> NtResult {
    tp::cancel_wait_completion_packet(rq, wcp_handle, remove_signaled_packet)
}

/// `NtCreateTimer2`.
pub(crate) fn create_timer2(
    rq: &Requestor<'_>,
    timer_handle: UserOut<'_, Handle>,
    reserved1: UserVa,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    attributes: u32,
    desired_access: u32,
) -> NtResult {
    reserved1.ignore("NtCreateTimer2 Reserved1 is unused per NT contract");
    let oa = object_attributes.capture_oa()?;
    let pending = tp::create_timer2_core(rq, oa, attributes, desired_access)?;
    pending.publish_to(timer_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetTimer2`.
pub(crate) fn set_timer2(
    rq: &Requestor<'_>,
    timer_handle: Handle,
    due_time: UserIn<'_, i64>,
    period: UserIn<'_, i64>,
    parameters: UserVa,
) -> NtResult {
    parameters.ignore("NtSetTimer2 optional T2_SET_PARAMETERS is not used");
    let due = due_time.read()?;
    let per = period.read_opt()?.unwrap_or(0);
    tp::set_timer2_core(rq, timer_handle, due, per)
}

/// `NtCancelTimer2`.
pub(crate) fn cancel_timer2(
    rq: &Requestor<'_>,
    timer_handle: Handle,
    parameters: UserVa,
) -> NtResult {
    parameters.ignore("NtCancelTimer2 optional T2_CANCEL_PARAMETERS is not used");
    tp::cancel_timer2_core(rq, timer_handle)
}

/// `NtCreateIRTimer`.
pub(crate) fn create_ir_timer<'s>(
    rq: &'s Requestor<'s>,
    timer_handle: UserOut<'s, Handle>,
    reserved: UserIn<'s, u32>,
    desired_access: u32,
) -> NtResult {
    let id = reserved.read_opt()?.unwrap_or(0);
    let pending = tp::create_ir_timer_core(rq, id, desired_access)?;
    pending.publish_to(timer_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetIRTimer`.
pub(crate) fn set_ir_timer<'s>(
    rq: &'s Requestor<'s>,
    timer_handle: Handle,
    due_time: UserIn<'s, i64>,
) -> NtResult {
    if due_time.is_null() {
        let _ = tp::cancel_ir_timer_core(rq, timer_handle)?;
        return Ok(NtSuccess::SUCCESS);
    }
    let due = due_time.read()?;
    let _ = tp::set_ir_timer_core(rq, timer_handle, due)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCreateTimer`.
pub(crate) fn create_timer(
    rq: &Requestor<'_>,
    timer_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    timer_type: u32,
) -> NtResult {
    if timer_type > 1 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let oa = object_attributes.capture_oa()?;
    let (pending, final_obj, existed) = tp::create_timer_core(rq, desired_access, oa, timer_type)?;
    pending.publish_to(timer_handle)?;
    final_obj.commit();
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtOpenTimer`.
pub(crate) fn open_timer(
    rq: &Requestor<'_>,
    timer_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let Some(oa) = object_attributes.capture_oa()? else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    let pending = tp::open_timer_core(rq, desired_access, oa)?;
    pending.publish_to(timer_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetTimer`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn set_timer(
    rq: &Requestor<'_>,
    timer_handle: Handle,
    due_time: UserIn<'_, i64>,
    timer_apc_routine: UserVa,
    timer_context: UserVa,
    _resume_timer: u8,
    period: i32,
    previous_state: UserOut<'_, u8>,
) -> NtResult {
    timer_context.ignore("NtSetTimer rejects non-null TimerApcRoutine; context is unused");
    if period < 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if !timer_apc_routine.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
    }
    let due = due_time.read()?;
    let prev = tp::set_timer_core(rq, timer_handle, due, period)?;
    previous_state.write_opt(u8::from(prev))?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetTimerEx`.
pub(crate) fn set_timer_ex<'s>(
    rq: &'s Requestor<'s>,
    timer_handle: Handle,
    timer_set_information_class: u32,
    timer_set_information: UserInBuf<'s>,
    timer_set_information_length: u32,
) -> NtResult {
    if timer_set_information_class != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    if (timer_set_information_length as usize) < 48 {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let (due, has_apc, period_u32, prev_out) =
        timer_set_information.capture_timer_set_coalescable()?;
    if has_apc {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
    }
    if period_u32 > i32::MAX as u32 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let period = period_u32 as i32;
    let prev = tp::set_timer_core(rq, timer_handle, due, period)?;
    prev_out.write_opt(u8::from(prev))?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCancelTimer`.
pub(crate) fn cancel_timer(
    rq: &Requestor<'_>,
    timer_handle: Handle,
    current_state: UserOut<'_, u8>,
) -> NtResult {
    let was_set = tp::cancel_timer_core(rq, timer_handle)?;
    current_state.write_opt(u8::from(was_set))?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCreateWorkerFactory`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_worker_factory(
    rq: &Requestor<'_>,
    wf_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    iocp_handle: Handle,
    process_handle: Handle,
    start_routine: UserVa,
    start_param: UserVa,
    max_thread_count: u32,
    stack_reserve: usize,
    stack_commit: usize,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    tp::create_worker_factory_core(
        rq,
        desired_access,
        oa,
        iocp_handle,
        process_handle,
        start_routine,
        start_param,
        max_thread_count,
        stack_reserve,
        stack_commit,
        move |pending| pending.publish_to(wf_handle),
    )
}

/// `NtQueryInformationWorkerFactory`.
pub(crate) fn query_information_worker_factory(
    rq: &Requestor<'_>,
    wf_handle: Handle,
    class: u32,
    mut information: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    let info = tp::query_information_worker_factory_core(rq, wf_handle, class)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "WorkerFactoryBasicInformation fits in u32"
    )]
    let needed = size_of::<tp::WorkerFactoryBasicInformation>() as u32;
    return_length.write_opt(needed)?;
    if length < needed {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    information.write(info)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetInformationWorkerFactory`.
pub(crate) fn set_information_worker_factory(
    rq: &Requestor<'_>,
    wf_handle: Handle,
    class: u32,
    information: UserInBuf<'_>,
    length: u32,
) -> NtResult {
    const WF_TIMEOUT: u32 = 0;
    const WF_IDLE_TIMEOUT: u32 = 2;
    const WF_BINDING_COUNT: u32 = 3;
    const WF_THREAD_MINIMUM: u32 = 4;
    const WF_THREAD_MAXIMUM: u32 = 5;
    const WF_PAUSED: u32 = 6;
    const WF_ADJUST_THREAD_GOAL: u32 = 8;
    tp::set_information_worker_factory_core(rq, wf_handle, move || match class {
        WF_TIMEOUT | WF_IDLE_TIMEOUT => {
            if length < 8 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            Ok(tp::WorkerFactorySetCommand::Timeout(
                information.read::<i64>()?,
            ))
        }
        WF_THREAD_MINIMUM => {
            if length < 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            Ok(tp::WorkerFactorySetCommand::ThreadMinimum(
                information.read::<u32>()?,
            ))
        }
        WF_THREAD_MAXIMUM => {
            if length < 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            Ok(tp::WorkerFactorySetCommand::ThreadMaximum(
                information.read::<u32>()?,
            ))
        }
        WF_PAUSED => {
            if length < 1 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            Ok(tp::WorkerFactorySetCommand::Paused(
                information.read::<u8>()?,
            ))
        }
        WF_BINDING_COUNT => {
            if length < 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            Ok(tp::WorkerFactorySetCommand::BindingCount(
                information.read::<u32>()?,
            ))
        }
        WF_ADJUST_THREAD_GOAL => {
            if length < 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            Ok(tp::WorkerFactorySetCommand::AdjustThreadGoal(
                information.read::<u32>()?,
            ))
        }
        1 | 9..=14 => Ok(tp::WorkerFactorySetCommand::NoOp),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    })
}

/// `NtReleaseWorkerFactoryWorker`.
pub(crate) fn release_worker_factory_worker(rq: &Requestor<'_>, wf_handle: Handle) -> NtResult {
    tp::release_worker_factory_worker(rq, wf_handle)
}

/// `NtWorkerFactoryWorkerReady`.
pub(crate) fn worker_factory_worker_ready(rq: &Requestor<'_>, wf_handle: Handle) -> NtResult {
    tp::worker_factory_worker_ready(rq, wf_handle)
}

/// `NtWaitForWorkViaWorkerFactory`.
pub(crate) fn wait_for_work_via_worker_factory(
    rq: &Requestor<'_>,
    wf_handle: Handle,
    mut mini_packets: UserOutBuf<'_>,
    count: u32,
    packets_returned: UserOut<'_, u32>,
    deferred_work: UserInBuf<'_>,
) -> NtResult {
    if count == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if !deferred_work.is_null() {
        let cap = deferred_work.capture_buf()?;
        if let Some((port_handle, send_flags, send_msg)) = cap.capture_worker_deferred_alpc() {
            crate::alpc::syscalls::alpc_send_wait_receive_port(
                rq,
                port_handle,
                send_flags,
                send_msg,
                UserInOut::null(rq),
                UserMsgOut::null(rq),
                UserInOut::null(rq),
                UserInOut::null(rq),
                UserIn::null(rq),
            )
            .ok();
        }
    }
    let capped = (count as usize).min(64);
    let mut entries = [FileIoCompletionInformation::ZERO; 64];
    let dst_entries = entries
        .get_mut(..capped)
        .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
    match tp::wait_for_work_via_worker_factory_core(rq, wf_handle, dst_entries)? {
        tp::WorkerFactoryWaitOutcome::Packets(popped) => {
            let slice = entries
                .get(..popped)
                .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
            let src = FileIoCompletionInformation::as_bytes_slice(slice);
            mini_packets.copy_from_slice(src)?;
            #[expect(
                clippy::cast_possible_truncation,
                reason = "popped is bounded by capped <= 64"
            )]
            packets_returned.write(popped as u32)?;
            Ok(NtSuccess::SUCCESS)
        }
        tp::WorkerFactoryWaitOutcome::Release => {
            mini_packets.write(FileIoCompletionInformation::ZERO)?;
            packets_returned.write(1u32)?;
            Ok(NtSuccess::SUCCESS)
        }
        tp::WorkerFactoryWaitOutcome::Status(st) => NtSuccess::from_status(st),
    }
}

/// `NtShutdownWorkerFactory`.
pub(crate) fn shutdown_worker_factory(
    rq: &Requestor<'_>,
    wf_handle: Handle,
    pending_worker_count: UserOut<'_, u32>,
) -> NtResult {
    tp::shutdown_worker_factory_core(rq, wf_handle)?;
    pending_worker_count.write_opt(0u32)?;
    Ok(NtSuccess::SUCCESS)
}
