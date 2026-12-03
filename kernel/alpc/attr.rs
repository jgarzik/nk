//! ALPC message attributes, port sections, section views, resource reserves,
//! and security contexts (`NtAlpcCreate*` / `NtAlpcDelete*` / `Alpc*MessageAttribute`).

use super::{
    AlpcSection, DeliveredHandle, KernelMessage, MAX_ALPC_RESERVES, MAX_ALPC_SECTION_SIZE,
    MAX_PORT_SEC_CTXS, MAX_PORT_SECTIONS, PAGE_READWRITE, SECTION_MAP_READ, SECTION_MAP_WRITE,
    STATE, SecCtx, SendRef, alpc_object_type_code, attach_delivered_handles,
    capture_current_sender, ref_port, release_handle_transfer, release_handle_transfers,
};
use crate::mm::view;
use crate::ob::object::ObRef;
use crate::ob::{handle, object};
use crate::ps;
use crate::svc::capture;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_alpc::{HandleTransfer, PortId, ViewTransfer};
use nk_ntabi::alpc::*;
use nk_ntabi::status::*;
use nk_ob::handles::Attributes;

pub(super) struct CapturedSendAttrs {
    pub(super) view: Option<ViewTransfer>,
    pub(super) handle: Option<HandleTransfer>,
    pub(super) extra_handles: Vec<HandleTransfer>,
    pub(super) msg_ctx: usize,
    /// `(token_override, impersonation_level, from_security_context)`.
    /// When `from_security_context == true`, `impersonation_level` was already
    /// clamped at `NtAlpcCreateSecurityContext` time; otherwise it is an inline
    /// QoS override that must still be clamped by the caller's effective level.
    pub(super) sec_override: Option<(Option<ObRef>, u32, bool)>,
}

/// Capture optional send-side `ALPC_MESSAGE_ATTRIBUTES` (view, handle, context,
/// security).
///
/// # Safety
/// `attr_ptr` is null or satisfies `mode`.
pub(super) unsafe fn capture_send_attrs(
    port_id: PortId,
    attr_ptr: *const ALPC_MESSAGE_ATTRIBUTES,
    mode: i8,
) -> Result<CapturedSendAttrs, NTSTATUS> {
    if attr_ptr.is_null() {
        return Ok(CapturedSendAttrs {
            view: None,
            handle: None,
            extra_handles: Vec::new(),
            msg_ctx: 0,
            sec_override: None,
        });
    }
    // SAFETY: per the contract.
    let hdr = unsafe { capture::read(attr_ptr, mode) }?;
    let valid = hdr.ValidAttributes & hdr.AllocatedAttributes;
    let base = attr_ptr.cast::<u8>();

    let mut sec_override = None;
    if (valid & ALPC_MESSAGE_SECURITY_ATTRIBUTE) != 0
        && let Some(off) =
            alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_SECURITY_ATTRIBUTE)
    {
        // SAFETY: per the contract.
        let s = unsafe { capture::read(base.add(off).cast::<ALPC_SECURITY_ATTR>(), mode) }?;
        let found_ctx = if s.ContextHandle != 0 {
            let st = STATE.read();
            st.engine.ports_meta().find_map(|(owner_pid, meta)| {
                if !st.engine.same_server_group(port_id, owner_pid) {
                    return None;
                }
                meta.sec_ctxs
                    .iter()
                    .find(|c| c.handle == s.ContextHandle)
                    .map(|ctx| {
                        let tok = ctx.token.as_ref().map(|sr| {
                            // SAFETY: `sr` holds a live reference under `STATE`.
                            unsafe { ObRef::new(sr.body()) }
                        });
                        (tok, ctx.impersonation_level, true)
                    })
            })
        } else {
            None
        };
        if let Some(found) = found_ctx {
            sec_override = Some(found);
        } else if !s.QoS.is_null() {
            // SAFETY: per the contract.
            if let Ok(qos) = unsafe { capture::read(s.QoS, mode) } {
                sec_override = Some((None, qos.ImpersonationLevel.min(3), false));
            }
        }
    }

    let mut view_tx = None;
    if (valid & ALPC_MESSAGE_VIEW_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_VIEW_ATTRIBUTE)
    {
        // SAFETY: per the contract.
        let v = unsafe { capture::read(base.add(off).cast::<ALPC_DATA_VIEW_ATTR>(), mode) }?;
        let sec_id = v.SectionHandle as u64;
        let authorized = {
            let st = STATE.read();
            st.engine.ports_meta().any(|(owner_pid, meta)| {
                st.engine.same_server_group(port_id, owner_pid)
                    && meta.sections.iter().any(|s| s.id == sec_id)
            })
        };
        if !authorized {
            return Err(STATUS_INVALID_HANDLE);
        }
        view_tx = Some(ViewTransfer {
            section_id: sec_id,
            view_size: v.ViewSize,
        });
    }

    let mut handle_tx = None;
    let mut extra_handles_tx = Vec::new();
    let capture_one_handle = |raw_handle: u64,
                              hflags: u32,
                              req_type: u32,
                              desired: u32|
     -> Result<HandleTransfer, NTSTATUS> {
        let (obj, info) = handle::reference_for(raw_handle, None, 0, capture::handle_mode(mode))?;
        // SAFETY: `obj` is a live referenced object.
        let ty = unsafe { object::type_of(obj.body()) };
        let same_access = (hflags & ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS) != 0;
        let effective_access = if same_access || desired == 0 {
            info.granted
        } else {
            let req = ty.resolve_access(desired);
            if capture::is_user(mode) && (req & !info.granted) != 0 {
                return Err(STATUS_ACCESS_DENIED);
            }
            req & info.granted
        };
        let type_code = if req_type != 0 {
            req_type
        } else {
            alpc_object_type_code(ty)
        };
        Ok(HandleTransfer {
            object_body: obj.into_raw().expose_provenance(),
            object_type: type_code,
            granted_access: effective_access,
        })
    };
    if (valid & ALPC_MESSAGE_HANDLE_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_HANDLE_ATTRIBUTE)
    {
        // SAFETY: per the contract.
        let h = unsafe { capture::read(base.add(off).cast::<ALPC_HANDLE_ATTR>(), mode) }?;
        if (h.Flags & ALPC_HANDLEFLG_DUPLICATE_INDIRECT) != 0 {
            let count = (h.ObjectType as usize).min(16);
            if count > 0 && !h.Handle.is_null() {
                let arr = h.Handle.cast::<ALPC_HANDLE_ATTR32>();
                for i in 0..count {
                    // SAFETY: per the contract; fault-protected user read.
                    let entry = match unsafe { capture::read(arr.add(i), mode) } {
                        Ok(e) => e,
                        Err(st) => {
                            if let Some(ht) = handle_tx {
                                release_handle_transfer(ht);
                            }
                            release_handle_transfers(extra_handles_tx);
                            return Err(st);
                        }
                    };
                    if entry.Handle == 0 {
                        continue;
                    }
                    let ht = match capture_one_handle(
                        u64::from(entry.Handle),
                        entry.Flags | (h.Flags & !ALPC_HANDLEFLG_DUPLICATE_INDIRECT),
                        entry.ObjectType,
                        entry.DesiredAccess,
                    ) {
                        Ok(ht) => ht,
                        Err(st) => {
                            if let Some(ht0) = handle_tx {
                                release_handle_transfer(ht0);
                            }
                            release_handle_transfers(extra_handles_tx);
                            return Err(st);
                        }
                    };
                    if handle_tx.is_none() {
                        handle_tx = Some(ht);
                    } else {
                        if extra_handles_tx.try_reserve(1).is_err() {
                            release_handle_transfer(ht);
                            if let Some(ht0) = handle_tx {
                                release_handle_transfer(ht0);
                            }
                            release_handle_transfers(extra_handles_tx);
                            return Err(STATUS_INSUFFICIENT_RESOURCES);
                        }
                        extra_handles_tx.push(ht);
                    }
                }
            }
        } else if !h.Handle.is_null() {
            handle_tx = Some(capture_one_handle(
                h.Handle as u64,
                h.Flags,
                h.ObjectType,
                h.DesiredAccess,
            )?);
        }
    }

    let mut msg_ctx = 0usize;
    if (valid & ALPC_MESSAGE_CONTEXT_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
    {
        // SAFETY: per the contract.
        let c = match unsafe { capture::read(base.add(off).cast::<ALPC_CONTEXT_ATTR>(), mode) } {
            Ok(c) => c,
            Err(st) => {
                if let Some(ht) = handle_tx {
                    release_handle_transfer(ht);
                }
                release_handle_transfers(extra_handles_tx);
                return Err(st);
            }
        };
        msg_ctx = c.MessageContext.addr();
    }

    Ok(CapturedSendAttrs {
        view: view_tx,
        handle: handle_tx,
        extra_handles: extra_handles_tx,
        msg_ctx,
        sec_override,
    })
}

/// Populate `ReceiveMessageAttributes` in caller memory for a delivered message.
/// Always consumes and releases any `HandleTransfer` reference on `msg` even if
/// `attr_ptr` is null, does not request `HANDLE`, or fails to copy out.
///
/// # Safety
/// `attr_ptr` is null or satisfies `mode`.
pub(super) unsafe fn write_recv_attrs(
    receiving_port: PortId,
    attr_ptr: *mut ALPC_MESSAGE_ATTRIBUTES,
    msg: &KernelMessage,
    mode: i8,
) -> Result<(), NTSTATUS> {
    let mut pending_handles: Vec<HandleTransfer> = Vec::new();
    if let Some(ht) = msg.handle {
        pending_handles.push(ht);
    }
    pending_handles.extend_from_slice(&msg.extra_handles);
    let mut mapped_view: Option<*mut c_void> = None;
    let mut opened_handles: Vec<DeliveredHandle> = Vec::new();
    let res = (|| -> Result<(), NTSTATUS> {
        if attr_ptr.is_null() {
            return Ok(());
        }
        // SAFETY: per the contract.
        let mut hdr = unsafe { capture::read(attr_ptr, mode) }?;
        let alloc = hdr.AllocatedAttributes;
        let base = attr_ptr.cast::<u8>();
        let mut valid = 0u32;

        if let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_CONTEXT_ATTRIBUTE) {
            let ctx = ALPC_CONTEXT_ATTR {
                PortContext: core::ptr::with_exposed_provenance_mut(msg.port_context),
                MessageContext: core::ptr::with_exposed_provenance_mut(msg.message_context),
                Sequence: msg.sequence,
                MessageId: msg.id.0,
                CallbackId: msg.callback_id as u32,
                _pad: 0,
            };
            // SAFETY: per the contract.
            unsafe { capture::write(base.add(off).cast::<ALPC_CONTEXT_ATTR>(), ctx, mode) }?;
            valid |= ALPC_MESSAGE_CONTEXT_ATTRIBUTE;
        }

        if let Some(v) = msg.view
            && let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_VIEW_ATTRIBUTE)
            && let Ok((vbase, vsize)) =
                map_alpc_section_into_current(receiving_port, v.section_id, v.view_size, true)
        {
            mapped_view = Some(vbase);
            let dv = ALPC_DATA_VIEW_ATTR {
                Flags: 0,
                _pad: 0,
                SectionHandle: v.section_id as *mut c_void,
                ViewBase: vbase,
                ViewSize: vsize,
            };
            // SAFETY: per the contract.
            unsafe { capture::write(base.add(off).cast::<ALPC_DATA_VIEW_ATTR>(), dv, mode) }?;
            valid |= ALPC_MESSAGE_VIEW_ATTRIBUTE;
        }

        if !pending_handles.is_empty() {
            let to_open = core::mem::take(&mut pending_handles);
            if let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_HANDLE_ATTRIBUTE) {
                let kernel_handle = !capture::is_user(mode);
                for ht in to_open {
                    let body = core::ptr::with_exposed_provenance_mut::<u8>(ht.object_body);
                    let access = ht.granted_access;
                    // SAFETY: `body` carries one reference transferred from sender.
                    let opened = unsafe {
                        handle::open_with(
                            body,
                            access,
                            Attributes {
                                inherit: false,
                                protect_from_close: false,
                            },
                            kernel_handle,
                        )
                    };
                    release_handle_transfer(ht);
                    if let Ok(h) = opened {
                        opened_handles.push(DeliveredHandle {
                            handle: h,
                            object_type: ht.object_type,
                            granted_access: access,
                        });
                    }
                }
                if !opened_handles.is_empty() {
                    let ha = ALPC_HANDLE_ATTR {
                        Flags: ALPC_HANDLEFLG_DUPLICATE_INDIRECT,
                        _pad: 0,
                        Handle: core::ptr::null_mut(),
                        ObjectType: opened_handles.len() as u32,
                        DesiredAccess: 0,
                    };
                    // SAFETY: per the contract.
                    unsafe { capture::write(base.add(off).cast::<ALPC_HANDLE_ATTR>(), ha, mode) }?;
                    valid |= ALPC_MESSAGE_HANDLE_ATTRIBUTE;
                }
            } else {
                release_handle_transfers(to_open);
            }
        }

        hdr.ValidAttributes = valid;
        // SAFETY: per the contract.
        unsafe { capture::write(attr_ptr, hdr, mode) }?;
        Ok(())
    })();
    release_handle_transfers(pending_handles);
    if res.is_err() {
        for dh in opened_handles {
            let _ = handle::close_for(dh.handle, capture::handle_mode(mode));
        }
        if let Some(vbase) = mapped_view {
            let _ =
                crate::mm::view::NtUnmapViewOfSection(nk_ntabi::ob::Handle::CURRENT_PROCESS, vbase);
        }
    } else if !opened_handles.is_empty() {
        attach_delivered_handles(msg.id.0, opened_handles);
    }
    res
}

/// Map an ALPC port section (`section_id`) authorized for `caller_port` into
/// the current process directly via `mm::view::map_view_in_space`. When
/// `allow_peer` is `false` (`NtAlpcCreateSectionView`), the section must belong
/// to `caller_port` or its server group; when `true` (receiving a sender-transferred
/// `ViewTransfer`), connected peers are also authorized (`ALPC-2`).
pub(super) fn map_alpc_section_into_current(
    caller_port: PortId,
    section_id: u64,
    req_size: usize,
    allow_peer: bool,
) -> Result<(*mut c_void, usize), NTSTATUS> {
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
                        unsafe { ObRef::new(sec.section.body()) },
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
    let proc = ps::process::PsGetCurrentProcess();
    // SAFETY: current process is live.
    let Some(space) = (unsafe { ps::process::address_space(proc) }) else {
        return Err(STATUS_INVALID_HANDLE);
    };
    let protect = if writable {
        PAGE_READWRITE
    } else {
        nk_mm::protect::PAGE_READONLY
    };
    // SAFETY: `sec_ref` is a live `SECTION_TYPE` object and `space` is current process's space.
    let (base, size, _) = unsafe {
        view::map_view_in_space(
            sec_ref.body().cast(),
            space,
            0,
            sec_offset,
            map_size as u64,
            0,
            protect,
            nk_mm::vad::USER_PROBE_VA,
        )
    }?;
    {
        let mut st = STATE.lock();
        if let Some(meta) = st.engine.port_meta_mut(owner_port)
            && let Some(sec) = meta.sections.iter_mut().find(|s| s.id == section_id)
        {
            sec.remote_view_base = base;
        }
    }
    Ok((
        core::ptr::with_exposed_provenance_mut(base as usize),
        size as usize,
    ))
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

/// `NtAlpcCreatePortSection` (6 args, 2 stack): allocate a pagefile-backed
/// section bound to `port_handle`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCreatePortSection(
    port_handle: *mut c_void,
    _flags: u32,
    section_handle: *mut c_void,
    section_size: usize,
    alpc_section_handle: *mut *mut c_void,
    actual_section_size: *mut usize,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    if section_size == 0 || section_size > MAX_ALPC_SECTION_SIZE {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(size) = section_size.checked_next_multiple_of(4096) else {
        return STATUS_INVALID_PARAMETER;
    };
    let (sec_ref, writable) = if !section_handle.is_null() {
        match handle::reference_typed::<crate::mm::section::Section>(
            nk_ntabi::ob::Handle::from_raw(section_handle),
            SECTION_MAP_READ,
            capture::handle_mode(mode),
        ) {
            Ok((r, info)) => (r, (info.granted & SECTION_MAP_WRITE) != 0),
            Err(st) => return st,
        }
    } else {
        match view::create_pagefile_section(size as u64, PAGE_READWRITE, true) {
            Ok(r) => (r, true),
            Err(st) => return st,
        }
    };

    let sec_send = SendRef::from_obref(sec_ref.into_untyped());
    let insert_res: Result<u64, (NTSTATUS, SendRef)> = {
        let mut st = STATE.lock();
        let next_id = st.next_section_id;
        match st.engine.port_meta_mut(port_id) {
            Some(meta) if meta.sections.len() < MAX_PORT_SECTIONS => {
                if meta.sections.try_reserve(1).is_err() {
                    Err((STATUS_INSUFFICIENT_RESOURCES, sec_send))
                } else {
                    meta.sections.push(AlpcSection {
                        id: next_id,
                        section: sec_send,
                        offset: 0,
                        size,
                        writable,
                        remote_view_base: 0,
                    });
                    st.next_section_id = next_id.wrapping_add(1).max(1);
                    Ok(next_id)
                }
            }
            Some(_) => Err((STATUS_INSUFFICIENT_RESOURCES, sec_send)),
            None => Err((STATUS_INVALID_PORT_HANDLE, sec_send)),
        }
    };
    let sec_id = match insert_res {
        Ok(id) => id,
        Err((status, unused_ref)) => {
            drop(unused_ref);
            return status;
        }
    };

    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(alpc_section_handle, sec_id as *mut c_void, mode) } {
        let _ = remove_port_section(port_id, sec_id);
        return st;
    }
    if !actual_section_size.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(actual_section_size, size, mode) } {
            let _ = remove_port_section(port_id, sec_id);
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtAlpcDeletePortSection`: destroy an ALPC port section created by
/// `NtAlpcCreatePortSection`.
pub extern "C" fn NtAlpcDeletePortSection(
    port_handle: *mut c_void,
    _flags: u32,
    section_handle: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    if remove_port_section(port_id, section_handle as u64) {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_FOUND
    }
}

/// `NtAlpcCreateSectionView`: map a view of an ALPC port section into the
/// current process and fill `view_attributes`.
///
/// # Safety
/// `view_attributes` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCreateSectionView(
    port_handle: *mut c_void,
    _flags: u32,
    view_attributes: *mut ALPC_DATA_VIEW_ATTR,
) -> NTSTATUS {
    let mode = capture::mode();
    let Ok((_obj, port_id)) = ref_port(port_handle, mode) else {
        return STATUS_INVALID_PORT_HANDLE;
    };
    if view_attributes.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let mut attr = match unsafe { capture::read(view_attributes, mode) } {
        Ok(a) => a,
        Err(st) => return st,
    };
    let (base, size) = match map_alpc_section_into_current(
        port_id,
        attr.SectionHandle as u64,
        attr.ViewSize,
        false,
    ) {
        Ok(r) => r,
        Err(st) => return st,
    };
    attr.ViewBase = base;
    attr.ViewSize = size;
    // SAFETY: per the contract.
    match unsafe { capture::write(view_attributes, attr, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => {
            let _ =
                crate::mm::view::NtUnmapViewOfSection(nk_ntabi::ob::Handle::CURRENT_PROCESS, base);
            st
        }
    }
}

/// `NtAlpcDeleteSectionView`: unmap a view previously created by
/// `NtAlpcCreateSectionView`.
pub extern "C" fn NtAlpcDeleteSectionView(
    port_handle: *mut c_void,
    _flags: u32,
    view_base: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    if ref_port(port_handle, mode).is_err() {
        return STATUS_INVALID_PORT_HANDLE;
    }
    if view_base.is_null() {
        return STATUS_SUCCESS;
    }
    crate::mm::view::NtUnmapViewOfSection(nk_ntabi::ob::Handle::CURRENT_PROCESS, view_base)
}

/// `NtAlpcCreateResourceReserve`: reserve a message resource slot on `port_handle`.
///
/// # Safety
/// `resource_id` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCreateResourceReserve(
    port_handle: *mut c_void,
    _flags: u32,
    message_size: usize,
    resource_id: *mut *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let id = {
        let mut st = STATE.lock();
        let next_id = st.next_reserve_id;
        let Some(meta) = st.engine.port_meta_mut(port_id) else {
            return STATUS_INVALID_PORT_HANDLE;
        };
        if meta.reserves.len() >= MAX_ALPC_RESERVES || meta.reserves.try_reserve(1).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        meta.reserves.push((next_id, message_size));
        st.next_reserve_id = next_id.wrapping_add(1).max(1);
        next_id
    };
    if !resource_id.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(resource_id, id as *mut c_void, mode) } {
            let mut lock = STATE.lock();
            if let Some(meta) = lock.engine.port_meta_mut(port_id) {
                meta.reserves.retain(|&(rid, _)| rid != id);
            }
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtAlpcDeleteResourceReserve`: release a resource reserve created by
/// `NtAlpcCreateResourceReserve`.
pub extern "C" fn NtAlpcDeleteResourceReserve(
    port_handle: *mut c_void,
    _flags: u32,
    resource_id: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let rid = resource_id.addr();
    let mut st = STATE.lock();
    if let Some(meta) = st.engine.port_meta_mut(port_id) {
        meta.reserves.retain(|&(id, _)| id != rid);
    }
    STATUS_SUCCESS
}

/// `NtAlpcCreateSecurityContext`: capture the caller's token as an ALPC
/// security context handle, clamping `QoS.ImpersonationLevel` to the caller's
/// effective impersonation level (`SEC-1`).
///
/// # Safety
/// `security_attribute` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCreateSecurityContext(
    port_handle: *mut c_void,
    _flags: u32,
    security_attribute: *mut ALPC_SECURITY_ATTR,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    if security_attribute.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let mut attr = match unsafe { capture::read(security_attribute, mode) } {
        Ok(a) => a,
        Err(st) => return st,
    };
    let req_imp = if attr.QoS.is_null() {
        nk_alpc::SECURITY_IMPERSONATION
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(attr.QoS, mode) } {
            Ok(qos) => qos.ImpersonationLevel.min(3),
            Err(st) => return st,
        }
    };
    // Capture caller's effective token and impersonation level ceiling so a
    // thread impersonating at `Anonymous` or `Identification` can never create
    // a security context claiming a higher impersonation level (`SEC-1`).
    let captured = capture_current_sender();
    let imp_level = req_imp.min(captured.effective_level);
    let tok_ref = captured.token;
    let insert_res: Result<usize, (NTSTATUS, Option<SendRef>)> = {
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
    let ctx_id = match insert_res {
        Ok(id) => id,
        Err((status, unused_tok)) => {
            drop(unused_tok);
            return status;
        }
    };
    attr.ContextHandle = ctx_id;
    // SAFETY: per the contract.
    match unsafe { capture::write(security_attribute, attr, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => {
            let removed = {
                let mut g = STATE.lock();
                g.engine.port_meta_mut(port_id).and_then(|meta| {
                    meta.sec_ctxs
                        .iter()
                        .position(|c| c.handle == ctx_id)
                        .map(|pos| meta.sec_ctxs.swap_remove(pos))
                })
            };
            drop(removed);
            st
        }
    }
}

/// `NtAlpcDeleteSecurityContext`: delete an ALPC security context, dropping its
/// referenced token strictly outside `STATE.lock()`.
pub extern "C" fn NtAlpcDeleteSecurityContext(
    port_handle: *mut c_void,
    _flags: u32,
    context_handle: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let cid = context_handle.addr();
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
    STATUS_SUCCESS
}

/// `NtAlpcRevokeSecurityContext`: revoke an ALPC security context.
pub extern "C" fn NtAlpcRevokeSecurityContext(
    port_handle: *mut c_void,
    flags: u32,
    context_handle: *mut c_void,
) -> NTSTATUS {
    NtAlpcDeleteSecurityContext(port_handle, flags, context_handle)
}

/// `AlpcInitializeMessageAttribute`: initialize an `ALPC_MESSAGE_ATTRIBUTES`
/// header and report the required buffer size.
///
/// # Safety
/// `buffer` is null or writable for `buffer_size` bytes; `required_size` is
/// writable when non-null.
pub unsafe extern "C" fn AlpcInitializeMessageAttribute(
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
pub unsafe extern "C" fn AlpcGetMessageAttribute(
    buffer: *mut ALPC_MESSAGE_ATTRIBUTES,
    attribute_flag: u32,
) -> *mut c_void {
    if buffer.is_null() || attribute_flag == 0 || !attribute_flag.is_power_of_two() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    let allocated = unsafe { (*buffer).AllocatedAttributes };
    match nk_ntabi::alpc::alpc_attr_offset(allocated, attribute_flag) {
        // SAFETY: attribute sits within the caller's `ALPC_MESSAGE_ATTRIBUTES` buffer.
        Some(off) => unsafe { buffer.cast::<u8>().add(off).cast() },
        None => core::ptr::null_mut(),
    }
}
