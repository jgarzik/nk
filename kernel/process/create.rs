//! `NtCreateUserProcess` (slot 200, 11 args / 7 stack): create a new user-mode
//! process and its initial thread from a PE32+ executable path, caller-supplied
//! `RTL_USER_PROCESS_PARAMETERS`, `PS_CREATE_INFO`, and `PS_ATTRIBUTE_LIST`.

#![allow(non_snake_case)]
#![deny(unsafe_code)]

use super::{job, process, session, user};
pub(super) use crate::object::handle;
pub(super) use crate::object::object::ObRef;
pub(super) use crate::syscall::capture;
use alloc::string::String;
use alloc::vec::Vec;
pub(super) use core::mem::size_of;
use nk_ntabi::ob::OBJ_INHERIT;
use nk_ntabi::status::*;
use nk_object::handles::Attributes;

const PROCESS_CREATE_FLAGS_INHERIT_HANDLES: u32 = 0x0000_0004;
/// Windows `PROCESS_CREATE_FLAGS_CREATE_SESSION` (`ntdll!RtlCreateUserProcessEx`
/// maps `RTL_USER_PROCESS_PARAMETERS.Flags & 0x40000` (`RTL_USER_PROC_SESSION_LEADER`)
/// to `ProcessFlags |= 0x80` when `smss.exe` spawns a session leader).
const PROCESS_CREATE_FLAGS_CREATE_SESSION: u32 = 0x0000_0080;
const THREAD_CREATE_FLAGS_CREATE_SUSPENDED: u32 = 0x0000_0001;
pub(super) const RTL_USER_PROC_PARAMS_NORMALIZED: u32 = 0x0000_0001;

const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;
const STATUS_BAD_TOKEN_TYPE: NTSTATUS = 0xC000_00A8u32 as i32;

// `PS_CREATE_STATE`.
pub(super) const PS_CREATE_SUCCESS: u32 = 6;

/// `PS_CREATE_INFO` (88 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct PsCreateInfo {
    pub size: usize,
    pub state: u32,
    pub _pad0: u32,
    pub output_flags: u32,
    pub additional_file_access: u32,
    pub file_handle: nk_ntabi::ob::Handle,
    pub section_handle: nk_ntabi::ob::Handle,
    pub user_process_parameters_native: u64,
    pub user_process_parameters_wow64: u32,
    pub current_parameter_flags: u32,
    pub peb_address_native: u64,
    pub peb_address_wow64: u32,
    pub _pad1: u32,
    pub manifest_address: u64,
    pub manifest_size: u32,
    pub _pad2: u32,
}

const _: () = {
    assert!(size_of::<PsCreateInfo>() == 88);
};

crate::impl_pod_struct!(PsCreateInfo {
    size: usize,
    state: u32,
    _pad0: u32,
    output_flags: u32,
    additional_file_access: u32,
    file_handle: nk_ntabi::ob::Handle,
    section_handle: nk_ntabi::ob::Handle,
    user_process_parameters_native: u64,
    user_process_parameters_wow64: u32,
    current_parameter_flags: u32,
    peb_address_native: u64,
    peb_address_wow64: u32,
    _pad1: u32,
    manifest_address: u64,
    manifest_size: u32,
    _pad2: u32,
});

pub(crate) use capture::CapturedProcessParams as CapturedParams;

/// Owned input captured for `NtCreateUserProcess`.
pub(super) struct CreateUserProcessInput {
    pub(super) process_desired_access: u32,
    pub(super) thread_desired_access: u32,
    pub(super) proc_oa: Option<capture::CapturedObjectAttributes>,
    pub(super) thr_oa: Option<capture::CapturedObjectAttributes>,
    pub(super) process_flags: u32,
    pub(super) thread_flags: u32,
    pub(super) captured_params: Option<capture::CapturedProcessParams>,
    pub(super) image_name_nt: Option<String>,
    pub(super) parent_handle: Option<u64>,
    pub(super) token_handle: Option<u64>,
    pub(super) job_handles: Vec<u64>,
    pub(super) explicit_handles: Vec<u64>,
    pub(super) has_handle_list: bool,
}

/// Output values produced by [`create_user_process_core`] for writeback to
/// caller buffers before the handle pair is published.
pub(super) struct CreateUserProcessOutputs {
    pub(super) child_pid: u64,
    pub(super) child_tid: usize,
    pub(super) teb_va: nk_ntabi::UserVa,
    pub(super) image_info: nk_ntabi::mm::SECTION_IMAGE_INFORMATION,
    pub(super) params_va: u64,
    pub(super) peb_va: u64,
    pub(super) process_handle: nk_ntabi::ob::Handle,
    pub(super) thread_handle: nk_ntabi::ob::Handle,
}

/// Core implementation of `NtCreateUserProcess` after parameter capture.
pub(super) fn create_user_process_core(
    rq: &capture::Requestor<'_>,
    input: CreateUserProcessInput,
    write_outputs: impl FnOnce(CreateUserProcessOutputs) -> Result<(), NTSTATUS>,
) -> NtResult {
    let CreateUserProcessInput {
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
    } = input;

    let proc_oa_attrs = proc_oa.as_ref().map_or(0, |o| o.attributes());
    let thr_oa_attrs = thr_oa.as_ref().map_or(0, |o| o.attributes());
    let proc_assigned_sd = match proc_oa.as_ref() {
        Some(o) if o.has_security_descriptor() => crate::security::assign_created_sd_from_oa(
            Some(o),
            false,
            &crate::object::object::PROCESS_TYPE.generic_mapping_copy(),
            rq,
        )?,
        _ => None,
    };
    let thr_assigned_sd = match thr_oa.as_ref() {
        Some(o) if o.has_security_descriptor() => crate::security::assign_created_sd_from_oa(
            Some(o),
            false,
            &crate::object::object::THREAD_TYPE.generic_mapping_copy(),
            rq,
        )?,
        _ => None,
    };

    let image_path = match image_name_nt {
        Some(p) if !p.is_empty() => p,
        _ => match captured_params
            .as_ref()
            .filter(|p| !p.image_path.is_empty())
        {
            Some(p) => {
                let len = p
                    .image_path
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(p.image_path.len());
                String::from_utf16_lossy(&p.image_path[..len])
            }
            None => return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
        },
    };

    if crate::debug::trace_miss() {
        let caller_pid = process::current_pid();
        let cmd = captured_params
            .as_ref()
            .map(|p| alloc::string::String::from_utf16_lossy(&p.command_line))
            .unwrap_or_default();
        crate::debug::print(format_args!(
            "ps-spawn: caller={caller_pid} image=\"{image_path}\" cmd=\"{cmd}\"\n"
        ));
    }

    let parent_ref: ObRef<process::Process> = if let Some(ph) = parent_handle {
        handle::lookup::<process::Process, process::ProcessCreateProcess>(
            nk_ntabi::ob::Handle::from_u64(ph),
            rq,
        )?
        .into_inner()
    } else {
        process::CurrentProcess::get()
            .ok_or(STATUS_INVALID_HANDLE)?
            .reference()
    };

    let token_ref: Option<ObRef<crate::security::token::TokenBody>> = if let Some(th) = token_handle
    {
        let r = handle::lookup::<
            crate::security::token::TokenBody,
            crate::security::token::TokenAssignPrimary,
        >(nk_ntabi::ob::Handle::from_u64(th), rq)?
        .into_inner();
        if r.token().token_type != nk_security::token::TokenType::Primary {
            return Err(nk_ntabi::nt_err!(STATUS_BAD_TOKEN_TYPE));
        }
        let priv_ok = rq.has_privilege(nk_security::token::SE_ASSIGNPRIMARYTOKEN_PRIVILEGE);
        if !priv_ok {
            let assignable = crate::kcore::thread::CurrentThread::get()
                .and_then(|t| t.effective_token())
                .is_some_and(|(eff, _)| {
                    let ok = eff.is_child_or_sibling(&r);
                    if !ok && crate::debug::trace_miss() {
                        let c_auth = eff.authentication_id();
                        let t_auth = r.authentication_id();
                        let t_orig = r.origin();
                        kprintln!(
                            "ps-token-deny: caller_auth={c_auth:#x} target_auth={t_auth:#x} target_origin={t_orig:#x}"
                        );
                    }
                    ok
                });
            if !assignable {
                return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
            }
        }
        Some(r)
    } else {
        None
    };

    let mut job_refs: Vec<ObRef<job::Job>> = Vec::new();
    for jh in job_handles {
        let r = handle::lookup::<job::Job, job::JobAssignProcess>(
            nk_ntabi::ob::Handle::from_u64(jh),
            rq,
        )?
        .into_inner();
        job_refs.push(r);
    }

    let initial_session_id = if (process_flags & PROCESS_CREATE_FLAGS_CREATE_SESSION) != 0 {
        rq.require_privilege(nk_security::token::SE_TCB_PRIVILEGE)?;
        session::alloc_session_id()
    } else if let Some(ref tr) = token_ref {
        tr.session_id()
    } else {
        parent_ref.session_id_opt().unwrap_or(0)
    };
    let inherit_handles = (process_flags & PROCESS_CREATE_FLAGS_INHERIT_HANDLES) != 0;
    let bulk_inherit = inherit_handles && !has_handle_list;
    let explicit_token = if let Some(tr) = token_ref {
        Some(crate::security::token::duplicate_for_sub_process(&tr)?)
    } else {
        None
    };

    // Enforce caller `mode` when opening the image and apply `proc_assigned_sd`
    // before `publish_cid` and create-notify dispatch.
    let (proc_ref, params_va) = user::create_process_with_params_as(
        &image_path,
        captured_params.as_ref(),
        &parent_ref,
        bulk_inherit,
        initial_session_id,
        Some(rq),
        explicit_token,
        proc_assigned_sd.as_deref(),
    )?;

    let caller_suspended = (thread_flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;

    let setup_res = (|| -> Result<ObRef<crate::kcore::thread::Thread>, NTSTATUS> {
        let same_parent = process::CurrentProcess::get().is_some_and(|cp| cp.ptr_eq(&parent_ref));
        if let Some(ref cp) = captured_params {
            if same_parent {
                handle::duplicate_into_child_same_slot(
                    &parent_ref,
                    &proc_ref,
                    cp.console_handle as u64,
                    false,
                )?;
            }
            if inherit_handles && !has_handle_list {
                for h in [cp.std_input, cp.std_output, cp.std_error] {
                    handle::duplicate_into_child_same_slot(&parent_ref, &proc_ref, h as u64, true)?;
                }
            }
        }
        if inherit_handles {
            for &h in &explicit_handles {
                handle::duplicate_into_child_same_slot(&parent_ref, &proc_ref, h, true)?;
            }
        }

        if initial_session_id != 0 {
            let st = session::set_process_session(&proc_ref, initial_session_id);
            if !nt_success(st) {
                return Err(st);
            }
        }

        if let Some(first_job) = job_refs.first() {
            let st = job::assign_process(first_job, &proc_ref);
            if !nt_success(st) {
                return Err(st);
            }
        } else if let Some(jr) = parent_ref.reference_job() {
            let st = job::assign_process(&jr, &proc_ref);
            if !nt_success(st) {
                return Err(st);
            }
        }

        let (entry, peb_va, stack_reserve, stack_commit, image_info) = match proc_ref.user_state() {
            Some(s) => (
                s.entry_va,
                s.peb_va,
                s.image_info.MaximumStackSize,
                s.image_info.CommittedStackSize,
                s.image_info,
            ),
            None => return Err(STATUS_UNSUCCESSFUL),
        };
        let th_ref = user::create_thread(
            &proc_ref,
            entry,
            peb_va,
            stack_reserve,
            stack_commit,
            true,
            true,
            thr_assigned_sd.as_deref(),
        )?;

        let child_pid = proc_ref.pid();
        let (child_tid, teb_va) = (process::thread_tid(&th_ref), process::thread_teb(&th_ref));
        if crate::debug::trace_miss() {
            crate::debug::print(format_args!(
                "ps-new: pid={child_pid} caller={} image=\"{image_path}\"\n",
                process::current_pid()
            ));
        }

        let p_kh = handle::is_kernel_handle_open(rq, proc_oa_attrs);
        let t_kh = handle::is_kernel_handle_open(rq, thr_oa_attrs);
        let p_acc = if process_desired_access == 0 {
            PROCESS_ALL_ACCESS
        } else {
            process_desired_access
        };
        let t_acc = if thread_desired_access == 0 {
            THREAD_ALL_ACCESS
        } else {
            thread_desired_access
        };
        let ph = handle::PendingHandle::reserve_typed(
            &proc_ref,
            p_acc,
            Attributes {
                inherit: (proc_oa_attrs & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            p_kh,
        )?;
        let th = handle::PendingHandle::reserve_typed(
            &th_ref,
            t_acc,
            Attributes {
                inherit: (thr_oa_attrs & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            t_kh,
        )?;
        write_outputs(CreateUserProcessOutputs {
            child_pid,
            child_tid,
            teb_va: nk_ntabi::UserVa::from_usize(teb_va.addr()),
            image_info,
            params_va,
            peb_va,
            process_handle: ph.handle(),
            thread_handle: th.handle(),
        })?;
        handle::PendingHandle::publish_pair(ph, th)?;

        Ok(th_ref)
    })();

    let th_ref = match setup_res {
        Ok(t) => t,
        Err(st) => {
            user::mark_process_terminated(&proc_ref, STATUS_CANCELLED);
            return Err(st.into());
        }
    };

    if !caller_suspended {
        let _ = th_ref.resume();
    }
    Ok(NtSuccess::SUCCESS)
}
