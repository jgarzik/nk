//! Process, thread, job, and session system-service boundary adapters
//! (`#![deny(unsafe_code)]` + totality lints).
//!
//! All 25 `Nt*` services in the `process` subsystem enter here, capture and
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

use super::{ThreadSetInput, create, info, job, session};
use crate::arch::seh::Context;
use crate::kcore::thread::{self, Thread};
use crate::object::handle;
use crate::syscall::capture::{
    CapturedPsAttr, ProcessParamsSpec, PsAttrListSpec, Requestor, UserCounted, UserIn, UserInBuf,
    UserInOut, UserInOutBuf, UserOut, UserOutBuf, UserVa,
};
use crate::syscall::pod::IntoBytes;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::io::{UNICODE_STRING, UNICODE_STRING64};
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_ntabi::user::{CLIENT_ID, PROCESS_BASIC_INFORMATION};

/// Write a padding-free [`IntoBytes`] struct to caller buffer `(buf, len)` with
/// optional `return_length`, returning `STATUS_INFO_LENGTH_MISMATCH` if
/// `len < size_of::<T>()`.
fn write_info_struct<T: IntoBytes>(
    mut buf: UserOutBuf<'_>,
    len: u32,
    return_length: UserOut<'_, u32>,
    value: T,
) -> NtResult {
    const { assert!(size_of::<T>() <= u32::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "size_of::<T>() is compile-time asserted to fit in u32"
    )]
    let needed = size_of::<T>() as u32;
    return_length.write_opt(needed)?;
    if (len as usize) < size_of::<T>() {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    buf.write(value)?;
    Ok(NtSuccess::SUCCESS)
}

/// Write `bytes` to caller buffer `(buf, len)` with optional `return_length`,
/// returning `STATUS_INFO_LENGTH_MISMATCH` if `len < bytes.len()`.
fn write_info_out(
    mut buf: UserOutBuf<'_>,
    len: u32,
    return_length: UserOut<'_, u32>,
    bytes: &[u8],
) -> NtResult {
    let needed =
        u32::try_from(bytes.len()).map_err(|_| nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))?;
    return_length.write_opt(needed)?;
    if (len as usize) < bytes.len() {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    buf.copy_from_slice(bytes)?;
    Ok(NtSuccess::SUCCESS)
}

/// Write a fixed-size POD struct to caller buffer `(info, length)` with
/// best-effort `return_length` (job object query semantics).
fn write_job_pod<T: IntoBytes>(
    value: T,
    length: u32,
    mut info_buf: UserOutBuf<'_>,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    const { assert!(size_of::<T>() <= u32::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "size_of::<T>() is compile-time asserted to fit in u32"
    )]
    let needed = size_of::<T>() as u32;
    return_length.write_opt(needed).ok();
    if length < needed {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    info_buf.write(value)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtAlertThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/).
pub(crate) fn alert_thread(rq: &Requestor<'_>, thread_handle: Handle) -> NtResult {
    super::alert_thread(rq, thread_handle)
}

/// [`NtClose`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwclose).
pub(crate) fn close(rq: &Requestor<'_>, handle: Handle) -> NtResult {
    super::close(rq, handle)
}

/// [`NtOpenProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwopenprocess).
pub(crate) fn open_process(
    rq: &Requestor<'_>,
    process_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    client_id: UserIn<'_, CLIENT_ID>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let has_name = oa.name().is_some_and(|n| !n.is_empty());
    if has_name && !client_id.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_MIX));
    }
    if has_name || client_id.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let cid = client_id.read()?;
    let pending = super::open_process_core(rq, desired_access, oa.attributes(), cid)?;
    pending.publish_to(process_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtOpenThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwopenthread).
pub(crate) fn open_thread(
    rq: &Requestor<'_>,
    thread_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    client_id: UserIn<'_, CLIENT_ID>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let has_name = oa.name().is_some_and(|n| !n.is_empty());
    if has_name && !client_id.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_MIX));
    }
    if has_name || client_id.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let cid = client_id.read()?;
    let pending = super::open_thread_core(rq, desired_access, oa.attributes(), cid)?;
    pending.publish_to(thread_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtSetInformationThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwsetinformationthread).
pub(crate) fn set_information_thread(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    class: u32,
    information: UserInBuf<'_>,
    length: u32,
) -> NtResult {
    use crate::lib::process::info::{self as proc_info, ThreadSet};
    let Some(tset) = ThreadSet::from_raw(class) else {
        return if !proc_info::can_be_set(class) {
            Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS))
        } else {
            Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
        };
    };
    let input = match tset {
        ThreadSet::Priority => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::Priority(information.read::<i32>()?)
        }
        ThreadSet::BasePriority => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::BasePriority(information.read::<i32>()?)
        }
        ThreadSet::ImpersonationToken => {
            if length as usize != size_of::<*mut c_void>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::ImpersonationToken(information.read::<Handle>()?)
        }
        ThreadSet::HideFromDebugger => {
            if length != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::HideFromDebugger
        }
        ThreadSet::ZeroTlsCell => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::ZeroTlsCell(information.read::<u32>()?)
        }
        ThreadSet::IdealProcessor => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::IdealProcessor(information.read::<u32>()?)
        }
        ThreadSet::IoPriority => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::IoPriority(information.read::<u32>()?)
        }
        ThreadSet::PagePriority => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::PagePriority(information.read::<u32>()?)
        }
        ThreadSet::ActualBasePriority => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::ActualBasePriority(information.read::<i32>()?)
        }
        ThreadSet::GroupInformation => {
            if length as usize != size_of::<nk_ntabi::interrupt::GROUP_AFFINITY>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::GroupInformation(
                information.read::<nk_ntabi::interrupt::GROUP_AFFINITY>()?,
            )
        }
        ThreadSet::IdealProcessorEx => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::IdealProcessorEx(information.read::<[u8; 4]>()?)
        }
        ThreadSet::NameInformation => {
            if length as usize != size_of::<UNICODE_STRING>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            ThreadSetInput::NameInformation(information.capture_unicode_string()?)
        }
    };
    super::set_information_thread_core(rq, thread_handle, input)
}

/// [`NtTerminateThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwterminatethread).
pub(crate) fn terminate_thread(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    exit_status: NTSTATUS,
) -> NtResult {
    super::terminate_thread(rq, thread_handle, exit_status)
}

/// [`NtTerminateProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwterminateprocess).
pub(crate) fn terminate_process(
    rq: &Requestor<'_>,
    process_handle: Handle,
    exit_status: NTSTATUS,
) -> NtResult {
    info::terminate_process(rq, process_handle, exit_status)
}

/// `NtGetNextProcess`.
pub(crate) fn get_next_process(
    rq: &Requestor<'_>,
    process_handle: Handle,
    desired_access: u32,
    handle_attributes: u32,
    flags: u32,
    new_process_handle: UserOut<'_, Handle>,
) -> NtResult {
    let pending =
        info::get_next_process_core(rq, process_handle, desired_access, handle_attributes, flags)?;
    pending.publish_to(new_process_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtGetNextThread`.
pub(crate) fn get_next_thread(
    rq: &Requestor<'_>,
    process_handle: Handle,
    thread_handle: Handle,
    desired_access: u32,
    handle_attributes: u32,
    _flags: u32,
    new_thread_handle: UserOut<'_, Handle>,
) -> NtResult {
    let pending = info::get_next_thread_core(
        rq,
        process_handle,
        thread_handle,
        desired_access,
        handle_attributes,
    )?;
    pending.publish_to(new_thread_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtQueryInformationProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwqueryinformationprocess).
pub(crate) fn query_information_process(
    rq: &Requestor<'_>,
    process_handle: Handle,
    class: u32,
    information: UserInOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    let info_addr = information.addr();
    let mut info_slot = Some(information);
    let mut out_slot: Option<UserOutBuf<'_>> = None;
    let output = info::query_information_process_core(rq, process_handle, class, length, || {
        let info = info_slot
            .take()
            .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
        let (policy_u32, out_buf) = info.read_for_write::<u32>()?;
        out_slot = Some(out_buf);
        Ok(policy_u32)
    })?;
    let Some(mut out_buf) = out_slot.or_else(|| info_slot.map(UserInOutBuf::into_out)) else {
        return Err(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL));
    };
    match output {
        info::ProcQueryOutput::LengthMismatchBestEffort(needed) => {
            return_length.write_opt(needed).ok();
            Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))
        }
        info::ProcQueryOutput::Basic(pbi) => write_info_struct(out_buf, length, return_length, pbi),
        info::ProcQueryOutput::ExtBasic(pbi) => {
            const { assert!(size_of::<PROCESS_BASIC_INFORMATION>() <= u32::MAX as usize - 16) };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "PROCESS_BASIC_INFORMATION + 16 is 64 bytes"
            )]
            const EXT_LEN: u32 = (size_of::<PROCESS_BASIC_INFORMATION>() as u32).saturating_add(16);
            return_length.write_opt(EXT_LEN)?;
            out_buf.write_at(0, u64::from(EXT_LEN))?;
            out_buf.write_at(8, pbi)?;
            out_buf.write_at(56, 0u64)?;
            Ok(NtSuccess::SUCCESS)
        }
        info::ProcQueryOutput::Times(times) => {
            write_info_struct(out_buf, length, return_length, times)
        }
        info::ProcQueryOutput::ImageInfo(img) => {
            write_info_struct(out_buf, length, return_length, img)
        }
        info::ProcQueryOutput::Inline { buf, len } => {
            let slice = buf
                .get(..len)
                .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
            write_info_out(out_buf, length, return_length, slice)
        }
        info::ProcQueryOutput::ImageFileName(path) => {
            let str_bytes = path
                .len()
                .checked_mul(2)
                .ok_or(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            let tail_bytes = str_bytes
                .checked_add(2)
                .ok_or(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            let total = size_of::<UNICODE_STRING64>()
                .checked_add(tail_bytes)
                .ok_or(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            let total_u32 =
                u32::try_from(total).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            return_length.write_opt(total_u32)?;
            if (length as usize) < total {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            out_buf.check_user_range(total)?;
            let buf_va = info_addr
                .checked_add(size_of::<UNICODE_STRING64>())
                .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
            let us_len =
                u16::try_from(str_bytes).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            let us_max =
                u16::try_from(tail_bytes).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            let us = UNICODE_STRING64 {
                Length: us_len,
                MaximumLength: us_max,
                _pad0: 0,
                Buffer: buf_va as u64,
            };
            let mut tail = crate::rt::try_vec_with_capacity::<u8>(tail_bytes)?;
            for &unit in &path {
                tail.extend_from_slice(&unit.to_le_bytes());
            }
            tail.extend_from_slice(&0u16.to_le_bytes());
            out_buf.write_struct_then_tail(us, &tail)?;
            Ok(NtSuccess::SUCCESS)
        }
    }
}

/// [`NtSetInformationProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwsetinformationprocess).
pub(crate) fn set_information_process(
    rq: &Requestor<'_>,
    process_handle: Handle,
    class: u32,
    information: UserInOutBuf<'_>,
    length: u32,
) -> NtResult {
    let target = info::lookup_process_set(rq, process_handle)?;
    if information.is_null() && length != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    let Some(set_class) = crate::lib::process::info::ProcessSet::from_raw(class) else {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
    };
    let cmd = match set_class {
        crate::lib::process::info::ProcessSet::DeviceMap => {
            // The query's form of the structure is longer; its first member
            // here is a handle, and is all there is.
            if length != 8 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let directory = super::handle::lookup::<
                super::object::DirectoryBody,
                super::object::DirectoryTraverse,
            >(information.read::<Handle>()?, rq)?;
            info::ProcSetCommand::DeviceMap(super::object::ObRef::clone(&directory))
        }
        crate::lib::process::info::ProcessSet::DefaultHardErrorMode => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            info::ProcSetCommand::DefaultHardErrorMode(information.read::<u32>()?)
        }
        crate::lib::process::info::ProcessSet::PriorityClass => {
            if length != 2 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            info::ProcSetCommand::PriorityClass(information.read::<[u8; 2]>()?)
        }
        crate::lib::process::info::ProcessSet::BreakOnTermination => {
            rq.require_privilege(crate::lib::security::token::SE_DEBUG_PRIVILEGE)?;
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            info::ProcSetCommand::BreakOnTermination(information.read::<u32>()?)
        }
        crate::lib::process::info::ProcessSet::SessionInformation => {
            rq.require_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE)?;
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            info::ProcSetCommand::SessionInformation(information.read::<u32>()?)
        }
        crate::lib::process::info::ProcessSet::ExecuteFlags => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            info::ProcSetCommand::ExecuteFlags(information.read::<u32>()?)
        }
        crate::lib::process::info::ProcessSet::MitigationPolicy => {
            if !(8..=64).contains(&length) {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let len = length as usize;
            let mut buf = [0u8; 64];
            let dst = buf
                .get_mut(..len)
                .ok_or(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))?;
            information
                .copy_to_slice_for_write(dst)?
                .ignore("ProcessMitigationPolicy set-info reads input payload only");
            let hdr_bytes: [u8; 4] = buf
                .get(0..4)
                .and_then(|s| s.try_into().ok())
                .ok_or(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))?;
            let policy = u32::from_le_bytes(hdr_bytes) as usize;
            let mut payload = [0u8; 8];
            let payload_len = len.saturating_sub(4).min(8);
            let payload_end = 4usize
                .checked_add(payload_len)
                .ok_or(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))?;
            if let (Some(p_dst), Some(p_src)) =
                (payload.get_mut(..payload_len), buf.get(4..payload_end))
            {
                p_dst.copy_from_slice(p_src);
            }
            info::ProcSetCommand::MitigationPolicy {
                policy,
                new_val: u64::from_le_bytes(payload),
            }
        }
        crate::lib::process::info::ProcessSet::BasePriority => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            info::ProcSetCommand::BasePriority(information.read::<i32>()?)
        }
        crate::lib::process::info::ProcessSet::ExceptionPort => {
            const PTR_SZ: usize = size_of::<*mut c_void>();
            const DOUBLE_PTR_SZ: usize = PTR_SZ.saturating_mul(2);
            if length as usize != PTR_SZ && length as usize != DOUBLE_PTR_SZ {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            info::ProcSetCommand::ExceptionPort(information.read::<nk_ntabi::ob::Handle>()?)
        }
        crate::lib::process::info::ProcessSet::PriorityBoost => {
            if length < 1 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let _ = information.read::<u8>()?;
            info::ProcSetCommand::NoOp
        }
        crate::lib::process::info::ProcessSet::TlsInformation => {
            use crate::lib::process::tls::{TlsError, TlsRequestHeader};
            let map_tls_err = |e: TlsError| match e {
                TlsError::InfoLengthMismatch => nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH),
                TlsError::InsufficientResources => nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES),
                TlsError::InvalidParameter => nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER),
            };
            info::check_process_tls_access(&target)?;
            let len = length as usize;
            TlsRequestHeader::check_length(len).map_err(map_tls_err)?;
            let (mut buf, mut out_buf) = information.capture_for_write(len)?;
            let hdr = TlsRequestHeader::parse(&buf).map_err(map_tls_err)?;
            if rq.is_user() {
                out_buf.copy_from_slice(&buf)?;
            }
            info::apply_process_tls(&target, hdr, &mut buf)?;
            out_buf.copy_from_slice(&buf)?;
            return Ok(NtSuccess::SUCCESS);
        }
        crate::lib::process::info::ProcessSet::ConsoleHostProcess => {
            if length as usize != size_of::<u64>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            info::ProcSetCommand::ConsoleHostProcess(information.read::<u64>()?)
        }
        crate::lib::process::info::ProcessSet::FaultInformation => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let _ = information.read::<u32>()?;
            info::ProcSetCommand::NoOp
        }
        crate::lib::process::info::ProcessSet::TelemetryCoverage => info::ProcSetCommand::NoOp,
        crate::lib::process::info::ProcessSet::RaiseOnInvalidHandleClose => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            info::ProcSetCommand::RaiseOnInvalidHandleClose(information.read::<u32>()?)
        }
    };
    info::apply_process_set(rq, &target, cmd)
}

/// [`NtQueryInformationThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwqueryinformationthread).
pub(crate) fn query_information_thread(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    class: u32,
    mut information: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    match info::query_information_thread_core(rq, thread_handle, class)? {
        info::ThreadQueryOutput::Basic(tbi) => {
            write_info_struct(information, length, return_length, tbi)
        }
        info::ThreadQueryOutput::Group(ga) => {
            write_info_struct(information, length, return_length, ga)
        }
        info::ThreadQueryOutput::Inline { buf, len } => {
            let slice = buf
                .get(..len)
                .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
            write_info_out(information, length, return_length, slice)
        }
        info::ThreadQueryOutput::Name(name) => {
            let str_bytes = name
                .len()
                .checked_mul(2)
                .ok_or(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            let total = size_of::<UNICODE_STRING64>()
                .checked_add(str_bytes)
                .ok_or(nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            let total_u32 =
                u32::try_from(total).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            return_length.write_opt(total_u32)?;
            if (length as usize) < total {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            information.check_user_range(total)?;
            let buf_va = information
                .addr()
                .checked_add(size_of::<UNICODE_STRING64>())
                .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
            let us_len =
                u16::try_from(str_bytes).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            let us = UNICODE_STRING64 {
                Length: us_len,
                MaximumLength: us_len,
                _pad0: 0,
                Buffer: buf_va as u64,
            };
            let mut tail = crate::rt::try_vec_with_capacity::<u8>(str_bytes)?;
            for unit in name {
                tail.extend_from_slice(&unit.to_le_bytes());
            }
            information.write_struct_then_tail(us, &tail)?;
            Ok(NtSuccess::SUCCESS)
        }
    }
}

/// `NtCreateThreadEx`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_thread_ex<'s>(
    rq: &'s Requestor<'s>,
    thread_handle: UserOut<'s, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'s, OBJECT_ATTRIBUTES>,
    process_handle: Handle,
    start_routine: UserVa,
    argument: UserVa,
    create_flags: u32,
    _zero_bits: usize,
    stack_size: usize,
    maximum_stack_size: usize,
    attribute_list: UserCounted<'s, PsAttrListSpec>,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let mut out_client_id: Option<(UserOut<'s, CLIENT_ID>, usize, UserOut<'s, usize>)> = None;
    let mut out_teb_addr: Option<(UserOut<'s, nk_ntabi::UserVa>, usize, UserOut<'s, usize>)> = None;
    if let Some(attrs) = attribute_list.capture_ps_attributes(64 * 1024)? {
        for attr in attrs {
            match attr {
                CapturedPsAttr::ClientId {
                    dst,
                    size,
                    return_length,
                } => out_client_id = Some((dst, size, return_length)),
                CapturedPsAttr::TebAddress {
                    dst,
                    size,
                    return_length,
                } => out_teb_addr = Some((dst, size, return_length)),
                _ => {}
            }
        }
    }
    info::create_thread_ex_core(
        rq,
        info::CreateThreadExInput {
            desired_access,
            oa,
            process_handle,
            start_routine,
            argument,
            create_flags,
            stack_size,
            maximum_stack_size,
        },
        move |cid, teb_va| {
            if let Some((dst, size, ret_len)) = out_client_id
                && !dst.is_null()
                && size >= size_of::<CLIENT_ID>()
            {
                dst.write(cid)?;
                ret_len.write_opt(size_of::<CLIENT_ID>()).ok();
            }
            if let Some((dst, size, ret_len)) = out_teb_addr
                && !dst.is_null()
                && size >= size_of::<nk_ntabi::UserVa>()
            {
                dst.write(teb_va)?;
                ret_len.write_opt(size_of::<nk_ntabi::UserVa>()).ok();
            }
            Ok(())
        },
        move |pending| pending.publish_to(thread_handle),
    )
}

/// `NtResumeThread`.
pub(crate) fn resume_thread(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    previous_suspend_count: UserOut<'_, u32>,
) -> NtResult {
    let prev = info::resume_thread_core(rq, thread_handle)?;
    previous_suspend_count.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSuspendThread`.
pub(crate) fn suspend_thread(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    previous_suspend_count: UserOut<'_, u32>,
) -> NtResult {
    let target = handle::lookup::<Thread, thread::ThreadSuspendResume>(thread_handle, rq)?;
    let previous = target.suspend();
    // A refusal is reported with a count of zero.
    previous_suspend_count.write_opt(previous.unwrap_or(0))?;
    previous?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtAlertResumeThread`: alert the thread as `NtAlertThread` does, then
/// resume it as `NtResumeThread` does.
pub(crate) fn alert_resume_thread(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    previous_suspend_count: UserOut<'_, u32>,
) -> NtResult {
    let target = handle::lookup::<Thread, thread::ThreadSuspendResume>(thread_handle, rq)?;
    super::alert(&target, rq);
    previous_suspend_count.write_opt(target.resume())?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSuspendProcess`: suspend every thread of the process once more.
pub(crate) fn suspend_process(rq: &Requestor<'_>, process_handle: Handle) -> NtResult {
    each_thread(rq, process_handle, |thread| {
        // One that is ending, or suspended as often as can be, is passed over.
        thread.suspend().ok();
    })
}

/// `NtResumeProcess`: resume every thread of the process once.
pub(crate) fn resume_process(rq: &Requestor<'_>, process_handle: Handle) -> NtResult {
    each_thread(rq, process_handle, |thread| {
        thread.resume();
    })
}

/// Call `f` for each thread of a process, the caller's own last: suspended,
/// it does not come back until it is resumed.
fn each_thread(rq: &Requestor<'_>, process_handle: Handle, f: impl Fn(&Thread)) -> NtResult {
    let process = handle::lookup::<super::process::Process, super::process::ProcessSuspendResume>(
        process_handle,
        rq,
    )?;
    if process.is_terminating() {
        return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
    }
    let me = thread::current_id();
    let threads = super::cid::snapshot_process_threads(process.pid());
    let (own, others): (Vec<_>, Vec<_>) = threads.iter().partition(|t| t.as_ptr().addr() == me);
    for thread in others.into_iter().chain(own) {
        f(thread);
    }
    Ok(NtSuccess::SUCCESS)
}

/// [`NtGetContextThread`](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadcontext).
pub(crate) fn get_context_thread(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    thread_context: UserInOut<'_, Context>,
) -> NtResult {
    let (mut context, mut xstate, out) = thread_context.capture_context_ex()?;
    let target = handle::lookup::<Thread, thread::ThreadGetContext>(thread_handle, rq)?;
    check_context_parts(&context)?;
    crate::kcore::suspend::get_context(&target, &mut context, xstate.as_mut())?;
    out.write(context, xstate.as_ref())?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtSetContextThread`](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setthreadcontext).
pub(crate) fn set_context_thread(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    thread_context: UserIn<'_, Context>,
) -> NtResult {
    let (mut context, xstate) = thread_context.capture_context_ex()?;
    let target = handle::lookup::<Thread, thread::ThreadSetContext>(thread_handle, rq)?;
    check_context_parts(&context)?;
    if crate::arch::context_unsupported(&context) {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED));
    }
    crate::kcore::suspend::set_context(&target, &mut context, xstate.as_ref())
}

/// Refuse a context that names a part which needs more than a `CONTEXT`.
fn check_context_parts(context: &Context) -> Result<(), NtError> {
    if context.ContextFlags & 0xFF & !crate::arch::CONTEXT_PARTS != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    Ok(())
}

/// `NtCreateUserProcess`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_user_process<'s>(
    rq: &'s Requestor<'s>,
    process_handle: UserOut<'s, Handle>,
    thread_handle: UserOut<'s, Handle>,
    process_desired_access: u32,
    thread_desired_access: u32,
    process_object_attributes: UserIn<'s, OBJECT_ATTRIBUTES>,
    thread_object_attributes: UserIn<'s, OBJECT_ATTRIBUTES>,
    process_flags: u32,
    thread_flags: u32,
    process_parameters: UserCounted<'s, ProcessParamsSpec>,
    create_info: UserOut<'s, create::PsCreateInfo>,
    attribute_list: UserCounted<'s, PsAttrListSpec>,
) -> NtResult {
    let proc_oa = process_object_attributes.capture_oa()?;
    let thr_oa = thread_object_attributes.capture_oa()?;
    let captured_params = process_parameters
        .capture_process_params(1024 * 1024)?
        .map(|(_, cap)| cap);

    let mut image_name_nt: Option<String> = None;
    let mut parent_handle: Option<u64> = None;
    let mut token_handle: Option<u64> = None;
    let mut job_handles: Vec<u64> = Vec::new();
    let mut explicit_handles: Vec<u64> = Vec::new();
    let mut has_handle_list = false;
    let mut out_client_id: Option<(UserOut<'s, CLIENT_ID>, usize, UserOut<'s, usize>)> = None;
    let mut out_teb_addr: Option<(UserOut<'s, nk_ntabi::UserVa>, usize, UserOut<'s, usize>)> = None;
    let mut out_image_info: Option<(
        UserOut<'s, nk_ntabi::mm::SECTION_IMAGE_INFORMATION>,
        usize,
        UserOut<'s, usize>,
    )> = None;

    if let Some(attrs) = attribute_list.capture_ps_attributes(64 * 1024)? {
        for attr in attrs {
            match attr {
                CapturedPsAttr::ImageName(s) => image_name_nt = Some(s),
                CapturedPsAttr::ParentProcess(h) => parent_handle = Some(h),
                CapturedPsAttr::Token(h) => token_handle = Some(h),
                CapturedPsAttr::HandleList(hs) => {
                    has_handle_list = true;
                    explicit_handles.extend(hs);
                }
                CapturedPsAttr::JobList(js) => job_handles.extend(js),
                CapturedPsAttr::ClientId {
                    dst,
                    size,
                    return_length,
                } => out_client_id = Some((dst, size, return_length)),
                CapturedPsAttr::TebAddress {
                    dst,
                    size,
                    return_length,
                } => out_teb_addr = Some((dst, size, return_length)),
                CapturedPsAttr::ImageInfo {
                    dst,
                    size,
                    return_length,
                } => out_image_info = Some((dst, size, return_length)),
            }
        }
    }

    create::create_user_process_core(
        rq,
        create::CreateUserProcessInput {
            process_desired_access,
            thread_desired_access,
            proc_oa,
            thr_oa,
            process_flags,
            thread_flags,
            captured_params,
            image_name_nt,
            parent_handle,
            token_handle,
            job_handles,
            explicit_handles,
            has_handle_list,
        },
        move |out| {
            if let Some((dst, size, ret_len)) = out_client_id
                && !dst.is_null()
                && size >= size_of::<CLIENT_ID>()
            {
                let cid = CLIENT_ID {
                    UniqueProcess: Handle::from_u64(out.child_pid),
                    UniqueThread: Handle::from_usize(out.child_tid),
                };
                dst.write(cid)?;
                ret_len.write_opt(size_of::<CLIENT_ID>())?;
            }
            if let Some((dst, size, ret_len)) = out_teb_addr
                && !dst.is_null()
                && size >= size_of::<nk_ntabi::UserVa>()
            {
                dst.write(out.teb_va)?;
                ret_len.write_opt(size_of::<nk_ntabi::UserVa>())?;
            }
            if let Some((dst, size, ret_len)) = out_image_info
                && !dst.is_null()
                && size >= size_of::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>()
            {
                dst.write(out.image_info)?;
                ret_len.write_opt(size_of::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>())?;
            }
            if !create_info.is_null() {
                let out_ci = create::PsCreateInfo {
                    size: size_of::<create::PsCreateInfo>(),
                    state: create::PS_CREATE_SUCCESS,
                    _pad0: 0,
                    output_flags: 0,
                    additional_file_access: 0,
                    file_handle: Handle::NULL,
                    section_handle: Handle::NULL,
                    user_process_parameters_native: out.params_va,
                    user_process_parameters_wow64: 0,
                    current_parameter_flags: 0,
                    peb_address_native: out.peb_va,
                    peb_address_wow64: 0,
                    _pad1: 0,
                    manifest_address: 0,
                    manifest_size: 0,
                    _pad2: 0,
                };
                create_info.write(out_ci)?;
            }
            process_handle
                .write(out.process_handle)
                .and_then(|()| thread_handle.write(out.thread_handle))
        },
    )
}

/// `NtCreateJobObject`.
pub(crate) fn create_job_object(
    rq: &Requestor<'_>,
    job_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let (pending, target_ref, existed) = job::create_job_object_core(rq, desired_access, oa)?;
    pending.publish_to(job_handle)?;
    target_ref.commit();
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtOpenJobObject`.
pub(crate) fn open_job_object(
    rq: &Requestor<'_>,
    job_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let pending = job::open_job_object_core(rq, desired_access, oa)?;
    pending.publish_to(job_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtAssignProcessToJobObject`.
pub(crate) fn assign_process_to_job_object(
    rq: &Requestor<'_>,
    job_handle: Handle,
    process_handle: Handle,
) -> NtResult {
    job::assign_process_to_job_object(rq, job_handle, process_handle)
}

/// `NtQueryInformationJobObject`.
pub(crate) fn query_information_job_object(
    rq: &Requestor<'_>,
    job_handle: Handle,
    info_class: u32,
    mut info_buf: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    match job::query_information_job_object_core(rq, job_handle, info_class, length)? {
        job::JobQueryPayload::BasicAccounting(v) => {
            write_job_pod(v, length, info_buf, return_length)
        }
        job::JobQueryPayload::BasicAndIo(v) => write_job_pod(v, length, info_buf, return_length),
        job::JobQueryPayload::BasicLimits(v) => write_job_pod(v, length, info_buf, return_length),
        job::JobQueryPayload::ExtendedLimits(v) => {
            write_job_pod(v, length, info_buf, return_length)
        }
        job::JobQueryPayload::UiRestrictions(v) => {
            write_job_pod(v, length, info_buf, return_length)
        }
        job::JobQueryPayload::Group(v) => write_job_pod(v, length, info_buf, return_length),
        job::JobQueryPayload::CpuRate(v) => write_job_pod(v, length, info_buf, return_length),
        job::JobQueryPayload::ProcessIdList { needed, out } => {
            return_length.write_opt(needed).ok();
            let (bytes, status) = out?;
            info_buf.copy_from_slice(&bytes)?;
            Ok(status)
        }
    }
}

/// `NtSetInformationJobObject`.
pub(crate) fn set_information_job_object(
    rq: &Requestor<'_>,
    job_handle: Handle,
    info_class: u32,
    info_buf: UserInBuf<'_>,
    length: u32,
) -> NtResult {
    job::set_information_job_object_core(rq, job_handle, move || match info_class {
        job::JOB_OBJECT_BASIC_LIMIT_INFORMATION => {
            if length as usize != size_of::<job::JobBasicLimits>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            Ok(job::JobSetInput::BasicLimits(
                info_buf.read::<job::JobBasicLimits>()?,
            ))
        }
        job::JOB_OBJECT_EXTENDED_LIMIT_INFORMATION => {
            if length as usize != size_of::<job::JobExtendedLimits>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            Ok(job::JobSetInput::ExtendedLimits(
                info_buf.read::<job::JobExtendedLimits>()?,
            ))
        }
        job::JOB_OBJECT_BASIC_UI_RESTRICTIONS => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            Ok(job::JobSetInput::UiRestrictions(info_buf.read::<u32>()?))
        }
        job::JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION => {
            if length as usize != size_of::<job::JobAssociateCompletionPort>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            Ok(job::JobSetInput::AssociateCompletionPort(
                info_buf.read::<job::JobAssociateCompletionPort>()?,
            ))
        }
        job::JOB_OBJECT_END_OF_JOB_TIME_INFORMATION
        | job::JOB_OBJECT_SECURITY_LIMIT_INFORMATION
        | job::JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION => Ok(job::JobSetInput::NoOp),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    })
}

/// `NtTerminateJobObject`.
pub(crate) fn terminate_job_object(
    rq: &Requestor<'_>,
    job_handle: Handle,
    exit_status: NTSTATUS,
) -> NtResult {
    job::terminate_job_object(rq, job_handle, exit_status)
}

/// `NtIsProcessInJob`.
pub(crate) fn is_process_in_job(
    rq: &Requestor<'_>,
    process_handle: Handle,
    job_handle: Handle,
) -> NtResult {
    job::is_process_in_job(rq, process_handle, job_handle)
}

/// `NtOpenSession`.
pub(crate) fn open_session(
    rq: &Requestor<'_>,
    session_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let (pending, held) = session::open_session_core(rq, desired_access, oa)?;
    pending.publish_to(session_handle)?;
    held.commit();
    Ok(NtSuccess::SUCCESS)
}

/// `NtNotifyChangeSession`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn notify_change_session(
    rq: &Requestor<'_>,
    session_handle: Handle,
    change_sequence_number: u32,
    change_time_stamp: UserIn<'_, i64>,
    event: u32,
    new_state: u32,
    _previous_state: u32,
    payload: UserInBuf<'_>,
    payload_size: u32,
) -> NtResult {
    rq.require_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE)?;
    let _ = change_time_stamp.read_opt()?;
    if payload_size > 0 {
        if payload.is_null() || payload_size > 65536 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        if rq.is_user() {
            payload.probe_read(payload_size as usize, 1)?;
        }
    }
    session::notify_change_session_core(
        rq,
        session_handle,
        change_sequence_number,
        event,
        new_state,
    )
}

/// `NtCreateDebugObject`.
pub(crate) fn create_debug_object(
    rq: &Requestor<'_>,
    debug_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    flags: u32,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    super::debug::create(rq, desired_access, oa, flags, |pending| {
        pending.publish_to(debug_handle)
    })
}

/// `NtSetInformationDebugObject`.
pub(crate) fn set_information_debug_object(
    rq: &Requestor<'_>,
    debug_handle: Handle,
    class: u32,
    information: UserInBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if class != super::debug::DEBUG_OBJECT_FLAGS {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if length != 4 {
        return_length.write_opt(4)?;
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    super::debug::set_flags(rq, debug_handle, information.read()?)
}

/// `NtWaitForDebugEvent`: `state_change` is checked, and never written, since
/// there is no event.
pub(crate) fn wait_for_debug_event(
    rq: &Requestor<'_>,
    debug_handle: Handle,
    alertable: u8,
    timeout: UserIn<'_, i64>,
    state_change: UserOutBuf<'_>,
) -> NtResult {
    let timeout = timeout.read_opt()?;
    state_change.probe_write(super::debug::STATE_CHANGE_SIZE, 8)?;
    super::debug::wait(rq, debug_handle, alertable != 0, timeout)
}

/// `NtSetTimerResolution`: request (`set_resolution != 0`) or release
/// (`set_resolution == 0`) the calling process's single timer-resolution
/// request and write the resulting active system resolution to `current_time`.
pub(crate) fn set_timer_resolution(
    _rq: &Requestor<'_>,
    desired_time: u32,
    set_resolution: u8,
    current_time: UserOut<'_, u32>,
) -> NtResult {
    let enabling = set_resolution != 0;
    let res = super::process::with_active_address_space(|proc| {
        let mut cfg = proc.config.lock();
        let old_token = cfg.timer_resolution;
        match crate::kcore::time::update_process_timer_resolution(
            &mut cfg.timer_resolution,
            desired_time,
            enabling,
        ) {
            Ok((prev, active)) => {
                cfg.timer_resolution_gen = cfg.timer_resolution_gen.wrapping_add(1);
                Ok(Ok((prev, active, old_token, cfg.timer_resolution_gen)))
            }
            Err(crate::lib::kcore::clock::ResolutionNotSet { active }) => Ok(Err(active)),
        }
    })
    .unwrap_or(Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)))?;

    let (prev, active, old_token, gen_after) = match res {
        Ok(tuple) => tuple,
        Err(active) => {
            // Windows 10 19045.2006 (`oracle/user/timer.txt`) still writes
            // `*CurrentResolution` when returning `STATUS_TIMER_RESOLUTION_NOT_SET`
            // (and faults with `STATUS_ACCESS_VIOLATION` if unwritable).
            current_time.write(active)?;
            return Err(nk_ntabi::nt_err!(STATUS_TIMER_RESOLUTION_NOT_SET));
        }
    };
    if let Err(err) = current_time.write(active) {
        // Restore the process's prior timer-resolution ownership on write fault
        // only if no concurrent `NtSetTimerResolution` or exit has advanced
        // `timer_resolution_gen`, preventing ABA clobber of another thread's
        // identical request (`oracle/user/timer.txt`).
        super::process::with_active_address_space(|proc| {
            let mut cfg = proc.config.lock();
            if cfg.timer_resolution_gen != gen_after {
                return;
            }
            if let Some(prev_res) = old_token.requested_resolution() {
                let _restored = crate::kcore::time::update_process_timer_resolution(
                    &mut cfg.timer_resolution,
                    prev_res,
                    true,
                );
            } else {
                crate::kcore::time::release_process_timer_resolution(&mut cfg.timer_resolution);
            }
            cfg.timer_resolution_gen = cfg.timer_resolution_gen.wrapping_add(1);
        });
        return Err(err);
    }
    if enabling {
        crate::kcore::time::nudge_clock_tightened(prev, active);
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtAlertThreadByThreadId`: signal the target thread's per-thread alert latch.
pub(crate) fn alert_thread_by_thread_id(_rq: &Requestor<'_>, thread_id: UserVa) -> NtResult {
    let tid = thread_id.addr() as u64;
    let target = super::cid::lookup_thread(tid)?;
    target.tid_alert_event().set();
    Ok(NtSuccess::SUCCESS)
}

/// `NtWaitForAlertByThreadId`: wait on the calling thread's per-thread alert latch.
pub(crate) fn wait_for_alert_by_thread_id(
    _rq: &Requestor<'_>,
    address: UserVa,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    address.ignore("alert-by-thread-id waits on the thread latch; address is diagnostic only");
    let due = timeout.read_opt()?;
    thread::wait_for_alert_by_thread_id_captured(due)
}

/// [`NtDelayExecution`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kedelayexecutionthread):
/// sleep for `delay_interval` (negative = relative 100ns, positive = absolute).
pub(crate) fn delay_execution(
    rq: &Requestor<'_>,
    alertable: u8,
    delay_interval: UserIn<'_, i64>,
) -> NtResult {
    let interval = delay_interval.read()?;
    crate::kcore::wait::delay_execution_captured(rq.mode(), alertable != 0, interval)
}

/// `NtYieldExecution`: yield the current processor timeslice.
pub(crate) fn yield_execution(_rq: &Requestor<'_>) -> NtResult {
    crate::kcore::wait::yield_execution()
}

/// `NtQueueApcThread`: queue a user-mode APC to the thread named by `thread_handle`.
pub(crate) fn queue_apc_thread(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    apc_routine: UserVa,
    apc_arg1: UserVa,
    apc_arg2: UserVa,
    apc_arg3: UserVa,
) -> NtResult {
    queue_apc_thread_ex(
        rq,
        thread_handle,
        Handle::NULL,
        apc_routine,
        apc_arg1,
        apc_arg2,
        apc_arg3,
    )
}

/// `NtQueueApcThreadEx`: queue a user-mode APC (special user APCs with
/// `reserve_handle == 1` are also supported as normal user APCs).
pub(crate) fn queue_apc_thread_ex(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    _reserve_handle: Handle,
    apc_routine: UserVa,
    apc_arg1: UserVa,
    apc_arg2: UserVa,
    apc_arg3: UserVa,
) -> NtResult {
    if apc_routine.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let target = handle::lookup::<Thread, thread::ThreadSetContext>(thread_handle, rq)?;
    crate::kcore::apc::queue_user_apc_to_thread(&target, apc_routine, apc_arg1, apc_arg2, apc_arg3)
}

/// `NtTestAlert`: check and clear the calling thread's alert flag.
pub(crate) fn test_alert(rq: &Requestor<'_>) -> NtResult {
    crate::kcore::apc::test_alert(rq.mode())
}

/// `NtFlushProcessWriteBuffers`: execute a full memory barrier on every online processor.
pub(crate) fn flush_process_write_buffers(_rq: &Requestor<'_>) -> NtResult {
    crate::kcore::flush_process_write_buffers()
}

/// `NtQueryPerformanceCounter`: return the monotonic performance counter and optional frequency.
pub(crate) fn query_performance_counter(
    _rq: &Requestor<'_>,
    counter: UserOut<'_, i64>,
    frequency_out: UserOut<'_, i64>,
) -> NtResult {
    let count = crate::kcore::time::performance_counter();
    counter.write(count)?;
    frequency_out.write_opt(crate::kcore::time::frequency().cast_signed())?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQuerySystemTime`: return current UTC system time (100ns since 1601-01-01).
pub(crate) fn query_system_time(_rq: &Requestor<'_>, current_time: UserOut<'_, i64>) -> NtResult {
    let now = crate::kcore::time::system_time().cast_signed();
    current_time.write(now)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtSetSystemTime`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsetsystemtime):
/// set the current UTC system wall clock and optionally return the prior wall-clock time.
pub(crate) fn set_system_time(
    _rq: &Requestor<'_>,
    new_time: UserIn<'_, i64>,
    previous_time: UserOut<'_, i64>,
) -> NtResult {
    let requested = new_time
        .read_opt()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    if requested < 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let old = crate::kcore::time::system_time().cast_signed();
    previous_time.write_opt(old)?;
    crate::kcore::time::set_system_time_captured(requested.cast_unsigned());
    Ok(NtSuccess::SUCCESS)
}

/// `NtQueryTimerResolution`: return maximum, minimum, and current timer resolution.
pub(crate) fn query_timer_resolution(
    _rq: &Requestor<'_>,
    maximum_time: UserOut<'_, u32>,
    minimum_time: UserOut<'_, u32>,
    current_time: UserOut<'_, u32>,
) -> NtResult {
    let (max_t, min_t, cur_t) = crate::kcore::time::query_timer_resolution();
    maximum_time.write(max_t)?;
    minimum_time.write(min_t)?;
    current_time.write(cur_t)?;
    Ok(NtSuccess::SUCCESS)
}
