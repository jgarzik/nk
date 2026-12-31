//! ALPC message attributes, port sections, section views, resource reserves,
//! and security contexts (`NtAlpcCreate*` / `NtAlpcDelete*`).

#![deny(unsafe_code)]

use super::{
    AlpcSection, MAX_ALPC_RESERVES, MAX_ALPC_SECTION_SIZE, MAX_PORT_SEC_CTXS, MAX_PORT_SECTIONS,
    OwnedTransfer, PAGE_READWRITE, SECTION_MAP_WRITE, STATE, SecCtx, alpc_object_type_code,
    capture_current_sender, ref_port,
};
use crate::lib::alpc::{PortId, ViewTransfer};
use crate::memory::view;
use crate::object::handle;
use crate::object::object::ObRef;
use crate::syscall::capture::{Requestor, UserVa};
use alloc::vec::Vec;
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
) -> Result<OwnedTransfer, NtError> {
    let (obj, info) = handle::reference_for(raw_handle, None, 0, rq)?;
    let ty = obj.object_type();
    let same_access = (hflags & ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS) != 0;
    let effective_access = if same_access || desired == 0 {
        info.granted
    } else {
        let req = ty.resolve_access(desired);
        if rq.is_user() && (req & !info.granted) != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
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
/// and per-port active-view tracking metadata are written only when
/// [`Self::commit`] publishes the view after user copy-out succeeds.
pub(super) struct AlpcPendingView {
    view: view::PendingProcessView,
    caller_port: PortId,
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
        let cur_pid = crate::process::process::current_pid();
        let mut st = STATE.lock();
        if let Some(meta) = st.engine.port_meta_mut(self.owner_port)
            && let Some(sec) = meta.sections.iter_mut().find(|s| s.id == self.section_id)
        {
            sec.remote_view_base = base;
        }
        if let Some(meta) = st.engine.port_meta_mut(self.caller_port)
            && !meta.views.contains(&(base, cur_pid))
            && meta.views.len() < super::MAX_PORT_SECTIONS
            && meta.views.try_reserve(1).is_ok()
        {
            meta.views.push((base, cur_pid));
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
) -> Result<AlpcPendingView, NtError> {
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
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
        };
        let authorized = if allow_peer {
            st.engine.can_use_section(caller_port, owner_pid)
        } else {
            st.engine.same_server_group(caller_port, owner_pid)
        };
        if !authorized {
            drop(st);
            drop(cloned);
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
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
        crate::lib::memory::protect::PAGE_READONLY
    };
    let pending_view =
        view::map_view_in_current_pending(&sec_ref, sec_offset, map_size as u64, protect)?;
    Ok(AlpcPendingView {
        view: pending_view,
        caller_port,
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
    flags: u32,
    section_handle: Handle,
    section_size: usize,
) -> Result<(PortId, u64, usize), NtError> {
    if (flags & !ALPC_CREATE_PORT_SECTION_VALID_MASK) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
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

    let insert_res: Result<u64, (NtError, ObRef<crate::memory::section::Section>)> = {
        let mut st = STATE.lock();
        let next_id = st.next_section_id;
        match st.engine.port_meta_mut(port_id) {
            Some(meta) if meta.sections.len() < MAX_PORT_SECTIONS => {
                if meta.sections.try_reserve(1).is_err() {
                    Err((nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES), sec_ref))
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
            Some(_) => Err((nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES), sec_ref)),
            None => Err((nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE), sec_ref)),
        }
    };
    let sec_id = match insert_res {
        Ok(id) => id,
        Err((status, unused_ref)) => {
            drop(unused_ref);
            return Err(status);
        }
    };
    Ok((port_id, sec_id, size))
}

/// `NtAlpcDeletePortSection`: destroy an ALPC port section created by
/// `NtAlpcCreatePortSection`.
pub(super) fn delete_port_section_core(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    section_handle: UserVa,
) -> NtResult {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    if remove_port_section(port_id, section_handle.as_u64()) {
        Ok(NtSuccess::SUCCESS)
    } else {
        Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))
    }
}

/// Core of `NtAlpcDeleteSectionView`.
///
/// Only unmaps a view that was mapped through `port_handle` (or its server
/// group) into the current process; null, unknown, or non-ALPC bases fail
/// with `STATUS_INVALID_ADDRESS` as on Windows 10.
pub(super) fn delete_section_view_core(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    view_base: UserVa,
) -> NtResult {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (_obj, port_id) =
        ref_port(rq, port_handle).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE))?;
    if view_base.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    }
    let base = view_base.as_u64();
    let cur_pid = crate::process::process::current_pid();
    let owner_view_port = {
        let mut st = STATE.lock();
        let found = st.engine.ports_meta().find_map(|(pid, meta)| {
            (st.engine.same_server_group(port_id, pid) && meta.views.contains(&(base, cur_pid)))
                .then_some(pid)
        });
        if let Some(vp) = found
            && let Some(meta) = st.engine.port_meta_mut(vp)
        {
            meta.views.retain(|&(b, p)| !(b == base && p == cur_pid));
        }
        found
    };
    let Some(view_port) = owner_view_port else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    };
    if let Err(st_err) = crate::memory::view::unmap_view_of_section(
        rq,
        nk_ntabi::ob::Handle::CURRENT_PROCESS,
        view_base,
    ) {
        let mut st = STATE.lock();
        if let Some(meta) = st.engine.port_meta_mut(view_port)
            && !meta.views.contains(&(base, cur_pid))
            && meta.views.try_reserve(1).is_ok()
        {
            meta.views.push((base, cur_pid));
        }
        return Err(st_err);
    }
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtAlpcCreateResourceReserve`.
pub(super) fn create_resource_reserve_core(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    message_size: usize,
) -> Result<(PortId, usize), NtError> {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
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

/// Remove a resource reserve entry on rollback.
pub(super) fn remove_resource_reserve(port_id: PortId, rid: usize) {
    let mut st = STATE.lock();
    if let Some(meta) = st.engine.port_meta_mut(port_id) {
        meta.reserves.retain(|&(id, _)| id != rid);
    }
}

/// Core of `NtAlpcDeleteResourceReserve`.
///
/// Returns `STATUS_INVALID_PARAMETER` for an id that was never a valid
/// resource reserve and `STATUS_INVALID_HANDLE` for a previously allocated id
/// that is not currently owned by `port_handle`.
pub(super) fn delete_resource_reserve_core(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    resource_id: UserVa,
) -> NtResult {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    let rid = resource_id.addr();
    let mut st = STATE.lock();
    if rid == 0 || rid >= st.next_reserve_id {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let Some(meta) = st.engine.port_meta_mut(port_id) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
    };
    let Some(pos) = meta.reserves.iter().position(|&(id, _)| id == rid) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
    };
    meta.reserves.swap_remove(pos);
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
    let insert_res: Result<usize, (NtError, Option<ObRef<crate::security::token::TokenBody>>)> = {
        let mut st = STATE.lock();
        let next_id = st.next_sec_id;
        match st.engine.port_meta_mut(port_id) {
            Some(meta) if meta.sec_ctxs.len() < MAX_PORT_SEC_CTXS => {
                if meta.sec_ctxs.try_reserve(1).is_err() {
                    Err((nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES), tok_ref))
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
            Some(_) => Err((nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES), tok_ref)),
            None => Err((nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE), tok_ref)),
        }
    };
    match insert_res {
        Ok(id) => Ok(id),
        Err((status, unused_tok)) => {
            drop(unused_tok);
            Err(status)
        }
    }
}

/// Remove a security context entry, dropping its token outside `STATE.lock()`.
/// Returns `true` if `cid` existed on `port_id`.
pub(super) fn remove_security_context(port_id: PortId, cid: usize) -> bool {
    let removed = {
        let mut st = STATE.lock();
        st.engine.port_meta_mut(port_id).and_then(|meta| {
            meta.sec_ctxs
                .iter()
                .position(|c| c.handle == cid)
                .map(|pos| meta.sec_ctxs.swap_remove(pos))
        })
    };
    let found = removed.is_some();
    drop(removed);
    found
}

/// Core of `NtAlpcDeleteSecurityContext` / `NtAlpcRevokeSecurityContext`.
pub(super) fn delete_security_context_core(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    context_handle: UserVa,
) -> NtResult {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    if remove_security_context(port_id, context_handle.addr()) {
        Ok(NtSuccess::SUCCESS)
    } else {
        Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))
    }
}
