//! ALPC message attributes, port sections, section views, resource reserves,
//! and security contexts (`NtAlpcCreate*` / `NtAlpcDelete*` / `Alpc*MessageAttribute`).

use super::{
    AlpcSection, MAX_ALPC_RESERVES, MAX_ALPC_SECTION_SIZE, MAX_PORT_SEC_CTXS, MAX_PORT_SECTIONS,
    OwnedTransfer, PAGE_READWRITE, SECTION_MAP_WRITE, STATE, SecCtx, alpc_object_type_code,
    capture_current_sender, ref_port,
};
use crate::memory::view;
use crate::object::handle;
use crate::object::object::ObRef;
use crate::syscall::capture::{Requestor, UserVa};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_alpc::{PortId, ViewTransfer};
use nk_ntabi::alpc::*;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::*;

pub(super) struct CapturedSendAttrs {
    pub(super) view: Option<ViewTransfer>,
    pub(super) handle: Option<OwnedTransfer>,
    pub(super) extra_handles: Vec<OwnedTransfer>,
    pub(super) msg_ctx: usize,
    /// `(token_override, impersonation_level, from_security_context)`.
    /// When `from_security_context == true`, `impersonation_level` was already
    /// clamped at `NtAlpcCreateSecurityContext` time; otherwise it is an inline
    /// QoS override that must still be clamped by the caller's effective level.
    pub(super) sec_override: Option<(Option<ObRef<crate::security::token::TokenBody>>, u32, bool)>,
}

impl CapturedSendAttrs {
    pub(super) fn empty() -> Self {
        Self {
            view: None,
            handle: None,
            extra_handles: Vec::new(),
            msg_ctx: 0,
            sec_override: None,
        }
    }
}

/// Look up an ALPC security context handle in `port_id`'s server group.
pub(super) fn lookup_security_context(
    port_id: PortId,
    ctx_handle: usize,
) -> Option<(Option<ObRef<crate::security::token::TokenBody>>, u32, bool)> {
    let st = STATE.read();
    st.engine.ports_meta().find_map(|(owner_pid, meta)| {
        if !st.engine.same_server_group(port_id, owner_pid) {
            return None;
        }
        meta.sec_ctxs
            .iter()
            .find(|c| c.handle == ctx_handle)
            .map(|ctx| {
                let tok = ctx.token.as_ref().map(ObRef::clone_ref);
                (tok, ctx.impersonation_level, true)
            })
    })
}

/// Check whether `sec_id` belongs to a port in `port_id`'s server group.
pub(super) fn is_section_authorized(port_id: PortId, sec_id: u64) -> bool {
    let st = STATE.read();
    st.engine.ports_meta().any(|(owner_pid, meta)| {
        st.engine.same_server_group(port_id, owner_pid)
            && meta.sections.iter().any(|s| s.id == sec_id)
    })
}

/// Reference a single caller handle for ALPC handle transfer.
pub(super) fn capture_one_handle(
    rq: &Requestor<'_>,
    raw_handle: u64,
    hflags: u32,
    desired: u32,
) -> Result<OwnedTransfer, NTSTATUS> {
    let (obj, info) = handle::reference_for(raw_handle, None, 0, rq)?;
    let ty = obj.object_type();
    let same_access = (hflags & ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS) != 0;
    let effective_access = if same_access || desired == 0 {
        info.granted
    } else {
        let req = ty.resolve_access(desired);
        if rq.is_user() && (req & !info.granted) != 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        req & info.granted
    };
    // Always derive the receiver-visible `ObjectType` from the kernel
    // object's actual type rather than trusting the sender's attribute.
    let type_code = alpc_object_type_code(ty);
    Ok(OwnedTransfer {
        object: obj,
        object_type: type_code,
        granted_access: effective_access,
    })
}

/// Convert a [`view::PendingProcessView`]'s base address into a [`UserVa`]
/// for ALPC/LPC view attribute copy-out.
pub(super) fn pending_view_va(v: &view::PendingProcessView) -> UserVa {
    UserVa::from_usize(v.base_usize())
}

/// A pending ALPC port-section view whose `AlpcSection.remote_view_base`
/// metadata is written only when [`Self::commit`] publishes the view after
/// user copy-out succeeds.
pub(super) struct AlpcPendingView {
    view: view::PendingProcessView,
    owner_port: PortId,
    section_id: u64,
}

impl AlpcPendingView {
    #[inline]
    pub(super) fn view_va(&self) -> UserVa {
        pending_view_va(&self.view)
    }

    #[inline]
    pub(super) fn size(&self) -> usize {
        self.view.size()
    }

    pub(super) fn commit(self) -> (u64, u64) {
        let (base, size) = self.view.commit();
        let mut st = STATE.lock();
        if let Some(meta) = st.engine.port_meta_mut(self.owner_port)
            && let Some(sec) = meta.sections.iter_mut().find(|s| s.id == self.section_id)
        {
            sec.remote_view_base = base;
        }
        (base, size)
    }
}

/// Map an ALPC port section (`section_id`) authorized for `caller_port` into
/// the current process directly via `mm::view::map_view_in_current_pending`.
/// When `allow_peer` is `false` (`NtAlpcCreateSectionView`), the section must
/// belong to `caller_port` or its server group; when `true` (receiving a
/// sender-transferred `ViewTransfer`), connected peers are also authorized.
pub(super) fn map_alpc_section_into_current(
    caller_port: PortId,
    section_id: u64,
    req_size: usize,
    allow_peer: bool,
) -> Result<AlpcPendingView, NTSTATUS> {
    let (owner_port, sec_ref, sec_offset, sec_size, writable) = {
        let st = STATE.read();
        let found = st.engine.ports_meta().find_map(|(owner_pid, meta)| {
            meta.sections
                .iter()
                .find(|s| s.id == section_id)
                .map(|sec| {
                    (
                        owner_pid,
                        // SAFETY: `sec.section` is live under `STATE`.
                        sec.section.clone_ref(),
                        sec.offset,
                        sec.size,
                        sec.writable,
                    )
                })
        });
        let Some((owner_pid, cloned, offset, size, writable)) = found else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let authorized = if allow_peer {
            st.engine.can_use_section(caller_port, owner_pid)
        } else {
            st.engine.same_server_group(caller_port, owner_pid)
        };
        if !authorized {
            drop(st);
            drop(cloned);
            return Err(STATUS_INVALID_HANDLE);
        }
        (owner_pid, cloned, offset, size, writable)
    };
    let map_size = if req_size == 0 {
        sec_size
    } else {
        req_size.min(sec_size)
    };
    let protect = if writable {
        PAGE_READWRITE
    } else {
        nk_memory::protect::PAGE_READONLY
    };
    let pending_view =
        view::map_view_in_current_pending(&sec_ref, sec_offset, map_size as u64, protect)?;
    Ok(AlpcPendingView {
        view: pending_view,
        owner_port,
        section_id,
    })
}

/// Remove a section from `port_id`'s `PortMeta` and drop its `SendRef` outside
/// `STATE.lock()`.
pub(super) fn remove_port_section(port_id: PortId, sec_id: u64) -> bool {
    let removed = {
        let mut st = STATE.lock();
        st.engine.port_meta_mut(port_id).and_then(|meta| {
            meta.sections
                .iter()
                .position(|s| s.id == sec_id)
                .map(|pos| meta.sections.swap_remove(pos))
        })
    };
    let found = removed.is_some();
    drop(removed);
    found
}

/// Core of `NtAlpcCreatePortSection`: allocate/bind a section on `port_handle`,
/// returning `(port_id, sec_id, actual_size)`.
pub(super) fn create_port_section_core(
    rq: &Requestor<'_>,
    port_handle: Handle,
    section_handle: Handle,
    section_size: usize,
) -> Result<(PortId, u64, usize), NtError> {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    if section_size == 0 || section_size > MAX_ALPC_SECTION_SIZE {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let Some(size) = section_size.checked_next_multiple_of(4096) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    let (sec_ref, writable) = if !section_handle.is_null() {
        let r = handle::lookup::<
            crate::memory::section::Section,
            crate::memory::section::SectionMapRead,
        >(section_handle, rq)?;
        let writable = (r.granted_access() & SECTION_MAP_WRITE) != 0;
        (r.into_inner(), writable)
    } else {
        (
            view::create_pagefile_section(size as u64, PAGE_READWRITE, true)?,
            true,
        )
    };

    let insert_res: Result<u64, (NTSTATUS, ObRef<crate::memory::section::Section>)> = {
        let mut st = STATE.lock();
        let next_id = st.next_section_id;
        match st.engine.port_meta_mut(port_id) {
            Some(meta) if meta.sections.len() < MAX_PORT_SECTIONS => {
                if meta.sections.try_reserve(1).is_err() {
                    Err((STATUS_INSUFFICIENT_RESOURCES, sec_ref))
                } else {
                    meta.sections.push(AlpcSection {
                        id: next_id,
                        section: sec_ref,
                        offset: 0,
                        size,
                        writable,
                        remote_view_base: 0,
                    });
                    st.next_section_id = next_id.wrapping_add(1).max(1);
                    Ok(next_id)
                }
            }
            Some(_) => Err((STATUS_INSUFFICIENT_RESOURCES, sec_ref)),
            None => Err((STATUS_INVALID_PORT_HANDLE, sec_ref)),
        }
    };
    let sec_id = match insert_res {
        Ok(id) => id,
        Err((status, unused_ref)) => {
            drop(unused_ref);
            return Err(status.into());
        }
    };
    Ok((port_id, sec_id, size))
}

/// `NtAlpcDeletePortSection`: destroy an ALPC port section created by
/// `NtAlpcCreatePortSection`.
pub(super) fn delete_port_section_core(
    rq: &Requestor<'_>,
    port_handle: Handle,
    section_handle: UserVa,
) -> NtResult {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    if remove_port_section(port_id, section_handle.as_u64()) {
        Ok(NtSuccess::SUCCESS)
    } else {
        Err(nk_ntabi::nt_err!(STATUS_NOT_FOUND))
    }
}

/// Core of `NtAlpcDeleteSectionView`.
pub(super) fn delete_section_view_core(
    rq: &Requestor<'_>,
    port_handle: Handle,
    view_base: UserVa,
) -> NtResult {
    if ref_port(rq, port_handle).is_err() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
    }
    if view_base.is_null() {
        return Ok(NtSuccess::SUCCESS);
    }
    crate::memory::view::unmap_view_of_section(rq, nk_ntabi::ob::Handle::CURRENT_PROCESS, view_base)
}

/// Core of `NtAlpcCreateResourceReserve`.
pub(super) fn create_resource_reserve_core(
    rq: &Requestor<'_>,
    port_handle: Handle,
    message_size: usize,
) -> Result<(PortId, usize), NtError> {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    let id = {
        let mut st = STATE.lock();
        let next_id = st.next_reserve_id;
        let Some(meta) = st.engine.port_meta_mut(port_id) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
        };
        if meta.reserves.len() >= MAX_ALPC_RESERVES || meta.reserves.try_reserve(1).is_err() {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        meta.reserves.push((next_id, message_size));
        st.next_reserve_id = next_id.wrapping_add(1).max(1);
        next_id
    };
    Ok((port_id, id))
}

/// Remove a resource reserve entry on rollback or delete.
pub(super) fn remove_resource_reserve(port_id: PortId, rid: usize) {
    let mut st = STATE.lock();
    if let Some(meta) = st.engine.port_meta_mut(port_id) {
        meta.reserves.retain(|&(id, _)| id != rid);
    }
}

/// Core of `NtAlpcDeleteResourceReserve`.
pub(super) fn delete_resource_reserve_core(
    rq: &Requestor<'_>,
    port_handle: Handle,
    resource_id: UserVa,
) -> NtResult {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    remove_resource_reserve(port_id, resource_id.addr());
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtAlpcCreateSecurityContext`: capture caller's token and install a
/// security context on `port_id`, returning `ctx_id`.
pub(super) fn create_security_context_core(
    port_id: PortId,
    req_imp: u32,
) -> Result<usize, NtError> {
    // Capture caller's effective token and impersonation level ceiling so a
    // thread impersonating at `Anonymous` or `Identification` can never create
    // a security context claiming a higher impersonation level.
    let captured = capture_current_sender();
    let imp_level = req_imp.min(captured.effective_level);
    let tok_ref = captured.token;
    let insert_res: Result<usize, (NTSTATUS, Option<ObRef<crate::security::token::TokenBody>>)> = {
        let mut st = STATE.lock();
        let next_id = st.next_sec_id;
        match st.engine.port_meta_mut(port_id) {
            Some(meta) if meta.sec_ctxs.len() < MAX_PORT_SEC_CTXS => {
                if meta.sec_ctxs.try_reserve(1).is_err() {
                    Err((STATUS_INSUFFICIENT_RESOURCES, tok_ref))
                } else {
                    meta.sec_ctxs.push(SecCtx {
                        handle: next_id,
                        token: tok_ref,
                        impersonation_level: imp_level,
                    });
                    st.next_sec_id = next_id.wrapping_add(1).max(1);
                    Ok(next_id)
                }
            }
            Some(_) => Err((STATUS_INSUFFICIENT_RESOURCES, tok_ref)),
            None => Err((STATUS_INVALID_PORT_HANDLE, tok_ref)),
        }
    };
    match insert_res {
        Ok(id) => Ok(id),
        Err((status, unused_tok)) => {
            drop(unused_tok);
            Err(status.into())
        }
    }
}

/// Remove a security context entry, dropping its token outside `STATE.lock()`.
pub(super) fn remove_security_context(port_id: PortId, cid: usize) {
    let removed = {
        let mut st = STATE.lock();
        st.engine.port_meta_mut(port_id).and_then(|meta| {
            meta.sec_ctxs
                .iter()
                .position(|c| c.handle == cid)
                .map(|pos| meta.sec_ctxs.swap_remove(pos))
        })
    };
    drop(removed);
}

/// Core of `NtAlpcDeleteSecurityContext` / `NtAlpcRevokeSecurityContext`.
pub(super) fn delete_security_context_core(
    rq: &Requestor<'_>,
    port_handle: Handle,
    context_handle: UserVa,
) -> NtResult {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    remove_security_context(port_id, context_handle.addr());
    Ok(NtSuccess::SUCCESS)
}

/// `AlpcInitializeMessageAttribute`: initialize an `ALPC_MESSAGE_ATTRIBUTES`
/// header and report the required buffer size.
///
/// # Safety
/// `buffer` is null or writable for `buffer_size` bytes; `required_size` is
/// writable when non-null.
pub(crate) unsafe extern "C" fn AlpcInitializeMessageAttribute(
    attribute_flags: u32,
    buffer: *mut ALPC_MESSAGE_ATTRIBUTES,
    buffer_size: usize,
    required_size: *mut usize,
) -> NTSTATUS {
    let needed = nk_ntabi::alpc::alpc_header_size(attribute_flags);
    if !required_size.is_null() {
        // SAFETY: per the contract.
        unsafe { required_size.write_unaligned(needed) };
    }
    if needed > buffer_size {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if !buffer.is_null() {
        // SAFETY: `buffer` is valid for at least `needed` bytes.
        unsafe {
            buffer.write_unaligned(ALPC_MESSAGE_ATTRIBUTES {
                AllocatedAttributes: attribute_flags,
                ValidAttributes: 0,
            });
        }
    }
    STATUS_SUCCESS
}

/// `AlpcGetMessageAttribute`: return a pointer to the requested single
/// attribute inside `buffer`, or null if not allocated or invalid.
///
/// # Safety
/// `buffer` is null or points to a valid `ALPC_MESSAGE_ATTRIBUTES` header.
pub(crate) unsafe extern "C" fn AlpcGetMessageAttribute(
    buffer: *mut ALPC_MESSAGE_ATTRIBUTES,
    attribute_flag: u32,
) -> *mut c_void {
    if buffer.is_null() || attribute_flag == 0 || !attribute_flag.is_power_of_two() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    let allocated = unsafe { (*buffer).AllocatedAttributes };
    match nk_ntabi::alpc::alpc_attr_offset(allocated, attribute_flag) {
        Some(off) => buffer.cast::<u8>().wrapping_add(off).cast(),
        None => core::ptr::null_mut(),
    }
}
