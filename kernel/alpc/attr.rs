//! ALPC message attributes, port sections, section views, resource reserves,
//! and security contexts (`NtAlpcCreate*` / `NtAlpcDelete*` / `Alpc*MessageAttribute`).

use super::{
    AlpcSection, DeliveredHandle, KernelMessage, MAX_ALPC_RESERVES, MAX_ALPC_SECTION_SIZE,
    MAX_PORT_SEC_CTXS, MAX_PORT_SECTIONS, PAGE_READWRITE, SECTION_MAP_WRITE, STATE, SecCtx,
    alpc_object_type_code, attach_delivered_handles, capture_current_sender, ref_port,
    release_handle_transfer, release_handle_transfers,
};
use crate::mm::view;
use crate::ob::object::ObRef;
use crate::ob::{handle, object};
use crate::svc::capture::{self, Requestor, UserIn, UserInOut, UserOut, UserVa};
use crate::svc::pod::FromBytes;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_alpc::{HandleTransfer, PortId, ViewTransfer};
use nk_ntabi::alpc::*;
use nk_ntabi::ob::Handle;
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

/// Read a POD structure `T` from a single-fetched byte snapshot at `off`.
fn read_pod_at<T: FromBytes>(bytes: &[u8], off: usize) -> Result<T, NTSTATUS> {
    let end = off
        .checked_add(core::mem::size_of::<T>())
        .ok_or(STATUS_ACCESS_VIOLATION)?;
    let slice = bytes.get(off..end).ok_or(STATUS_ACCESS_VIOLATION)?;
    T::read_from(slice).ok_or(STATUS_ACCESS_VIOLATION)
}

/// Capture optional send-side `ALPC_MESSAGE_ATTRIBUTES` (view, handle, context,
/// security) via a single fetch of the attribute buffer.
pub(super) fn capture_send_attrs<'s>(
    rq: &'s Requestor<'s>,
    port_id: PortId,
    attr: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
) -> Result<CapturedSendAttrs, NTSTATUS> {
    if attr.is_null() {
        return Ok(CapturedSendAttrs {
            view: None,
            handle: None,
            extra_handles: Vec::new(),
            msg_ctx: 0,
            sec_override: None,
        });
    }
    let (hdr, base) = attr.open_attr_buf()?;
    let (bytes, _out) = base.capture_all_for_write()?;
    let valid = hdr.ValidAttributes & hdr.AllocatedAttributes;

    let mut sec_override = None;
    if (valid & ALPC_MESSAGE_SECURITY_ATTRIBUTE) != 0
        && let Some(off) =
            alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_SECURITY_ATTRIBUTE)
    {
        let s = read_pod_at::<ALPC_SECURITY_ATTR>(&bytes, off)?;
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
                        let tok = ctx.token.as_ref().map(ObRef::clone_ref);
                        (tok, ctx.impersonation_level, true)
                    })
            })
        } else {
            None
        };
        if let Some(found) = found_ctx {
            sec_override = Some(found);
        } else if !s.QoS.is_null() {
            // SAFETY: `s.QoS` came from the single-fetched `ALPC_SECURITY_ATTR`
            // snapshot; `UserIn::read` probes and fault-copies for `UserMode`.
            if let Ok(qos) = unsafe { UserIn::new(s.QoS.cast_const(), rq) }.read() {
                sec_override = Some((None, qos.ImpersonationLevel.min(3), false));
            }
        }
    }

    let mut view_tx = None;
    if (valid & ALPC_MESSAGE_VIEW_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_VIEW_ATTRIBUTE)
    {
        let v = read_pod_at::<ALPC_DATA_VIEW_ATTR>(&bytes, off)?;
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
    let capture_one_handle =
        |raw_handle: u64, hflags: u32, desired: u32| -> Result<HandleTransfer, NTSTATUS> {
            let (obj, info) = handle::reference_for(raw_handle, None, 0, rq)?;
            // SAFETY: `obj` is a live referenced object.
            let ty = unsafe { object::type_of(obj.body()) };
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
            Ok(HandleTransfer {
                object_body: obj.into_raw().expose_provenance(),
                object_type: type_code,
                granted_access: effective_access,
            })
        };
    if (valid & ALPC_MESSAGE_HANDLE_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_HANDLE_ATTRIBUTE)
    {
        let h = read_pod_at::<ALPC_HANDLE_ATTR>(&bytes, off)?;
        if (h.Flags & ALPC_HANDLEFLG_DUPLICATE_INDIRECT) != 0 {
            let count = (h.ObjectType as usize).min(16);
            if count > 0 && !h.Handle.is_null() {
                const STRIDE: usize = core::mem::size_of::<ALPC_HANDLE_ATTR32>();
                // SAFETY: `h.Handle` and `h.ObjectType` (count) come from the
                // single-fetched `ALPC_HANDLE_ATTR` snapshot `h`.
                let arr_bytes =
                    unsafe { rq.nested_in_buf(h.Handle.cast(), count * STRIDE) }.capture_all()?;
                for chunk in arr_bytes.as_chunks::<STRIDE>().0 {
                    let Some(entry) = ALPC_HANDLE_ATTR32::read_from(chunk) else {
                        continue;
                    };
                    if entry.Handle == 0 {
                        continue;
                    }
                    let ht = match capture_one_handle(
                        u64::from(entry.Handle),
                        entry.Flags | (h.Flags & !ALPC_HANDLEFLG_DUPLICATE_INDIRECT),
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
                h.DesiredAccess,
            )?);
        }
    }

    let mut msg_ctx = 0usize;
    if (valid & ALPC_MESSAGE_CONTEXT_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
    {
        let c = match read_pod_at::<ALPC_CONTEXT_ATTR>(&bytes, off) {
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
/// `attr` is null, does not request `HANDLE`, or fails to copy out.
pub(super) fn write_recv_attrs(
    rq: &Requestor<'_>,
    receiving_port: PortId,
    attr: UserInOut<'_, ALPC_MESSAGE_ATTRIBUTES>,
    msg: &KernelMessage,
) -> Result<(), NTSTATUS> {
    let mut pending_handles: Vec<HandleTransfer> = Vec::new();
    if let Some(ht) = msg.handle {
        pending_handles.push(ht);
    }
    pending_handles.extend_from_slice(&msg.extra_handles);
    let mut mapped_view: Option<AlpcPendingView> = None;
    let mut pending_delivered: Vec<(handle::PendingHandle, u32, u32)> = Vec::new();
    let res = (|| -> Result<(), NTSTATUS> {
        if attr.is_null() {
            return Ok(());
        }
        let (mut hdr, attr_buf) = attr.open_attr_buf()?;
        let mut out = attr_buf.into_out();
        let alloc = hdr.AllocatedAttributes;
        let mut valid = 0u32;

        if let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_CONTEXT_ATTRIBUTE) {
            let ctx = ALPC_CONTEXT_ATTR {
                PortContext: core::ptr::with_exposed_provenance_mut(msg.port_context),
                MessageContext: core::ptr::with_exposed_provenance_mut(msg.message_context),
                Sequence: msg.sequence,
                MessageId: msg.id.0,
                CallbackId: u32::try_from(msg.callback_id).unwrap_or(u32::MAX),
                _pad: 0,
            };
            out.write_at(off, ctx)?;
            valid |= ALPC_MESSAGE_CONTEXT_ATTRIBUTE;
        }

        if let Some(v) = msg.view
            && let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_VIEW_ATTRIBUTE)
            && let Ok(pending_view) =
                map_alpc_section_into_current(receiving_port, v.section_id, v.view_size, true)
        {
            let dv = ALPC_DATA_VIEW_ATTR {
                Flags: 0,
                _pad: 0,
                SectionHandle: v.section_id as *mut c_void,
                ViewBase: pending_view.view_ptr(),
                ViewSize: pending_view.size(),
            };
            mapped_view = Some(pending_view);
            out.write_at(off, dv)?;
            valid |= ALPC_MESSAGE_VIEW_ATTRIBUTE;
        }

        if !pending_handles.is_empty() {
            let to_open = core::mem::take(&mut pending_handles);
            if let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_HANDLE_ATTRIBUTE) {
                let kernel_handle = !rq.is_user();
                for ht in to_open {
                    if ht.object_body == 0 {
                        continue;
                    }
                    let body = core::ptr::with_exposed_provenance_mut::<u8>(ht.object_body);
                    let access = ht.granted_access;
                    // SAFETY: `ht.object_body` carries one reference transferred from sender.
                    let obj = unsafe { object::ObRef::adopt(body) };
                    if let Ok(pending) = handle::PendingHandle::reserve_untyped(
                        &obj,
                        access,
                        Attributes {
                            inherit: false,
                            protect_from_close: false,
                        },
                        kernel_handle,
                    ) {
                        pending_delivered.push((pending, ht.object_type, access));
                    }
                }
                if !pending_delivered.is_empty() {
                    let ha = ALPC_HANDLE_ATTR {
                        Flags: ALPC_HANDLEFLG_DUPLICATE_INDIRECT,
                        _pad: 0,
                        Handle: core::ptr::null_mut(),
                        ObjectType: u32::try_from(pending_delivered.len()).unwrap_or(u32::MAX),
                        DesiredAccess: 0,
                    };
                    out.write_at(off, ha)?;
                    valid |= ALPC_MESSAGE_HANDLE_ATTRIBUTE;
                }
            } else {
                release_handle_transfers(to_open);
            }
        }

        hdr.ValidAttributes = valid;
        out.write(hdr)?;
        Ok(())
    })();
    release_handle_transfers(pending_handles);
    if res.is_err() {
        drop(pending_delivered);
        drop(mapped_view);
    } else {
        if let Some(v) = mapped_view {
            let _ = v.commit();
        }
        if !pending_delivered.is_empty() {
            let mut opened_handles = Vec::new();
            let _ = opened_handles.try_reserve(pending_delivered.len());
            for (pending, object_type, granted_access) in pending_delivered {
                if let Ok(h) = pending.publish() {
                    opened_handles.push(DeliveredHandle {
                        handle: h.as_u64(),
                        object_type,
                        granted_access,
                    });
                }
            }
            if !opened_handles.is_empty() {
                attach_delivered_handles(msg.id.0, opened_handles);
            }
        }
    }
    res
}

/// Convert a [`view::PendingProcessView`]'s base address into a user-space
/// pointer for ALPC/LPC view attribute copy-out.
pub(super) fn pending_view_ptr(v: &view::PendingProcessView) -> *mut c_void {
    core::ptr::with_exposed_provenance_mut(v.base_usize())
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
    pub(super) fn view_ptr(&self) -> *mut c_void {
        pending_view_ptr(&self.view)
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
        nk_mm::protect::PAGE_READONLY
    };
    let sec_typed = sec_ref
        .downcast::<crate::mm::section::Section>()
        .map_err(|_| STATUS_OBJECT_TYPE_MISMATCH)?;
    let pending_view =
        view::map_view_in_current_pending(&sec_typed, sec_offset, map_size as u64, protect)?;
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

/// `NtAlpcCreatePortSection` (6 args, 2 stack): allocate a pagefile-backed
/// section bound to `port_handle`.
pub(crate) fn alpc_create_port_section(
    rq: &Requestor<'_>,
    port_handle: Handle,
    _flags: u32,
    section_handle: Handle,
    section_size: usize,
    alpc_section_handle: UserOut<'_, *mut c_void>,
    actual_section_size: UserOut<'_, usize>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    if section_size == 0 || section_size > MAX_ALPC_SECTION_SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(size) = section_size.checked_next_multiple_of(4096) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let (sec_ref, writable) = if !section_handle.is_null() {
        let r = handle::lookup::<crate::mm::section::Section, crate::mm::section::SectionMapRead>(
            section_handle,
            rq,
        )?;
        let writable = (r.granted_access() & SECTION_MAP_WRITE) != 0;
        (r.into_inner(), writable)
    } else {
        (
            view::create_pagefile_section(size as u64, PAGE_READWRITE, true)?,
            true,
        )
    };

    let sec_send = sec_ref.into_untyped();
    let insert_res: Result<u64, (NTSTATUS, ObRef)> = {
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
            return Err(status);
        }
    };

    if let Err(st) = alpc_section_handle.write(sec_id as *mut c_void) {
        let _ = remove_port_section(port_id, sec_id);
        return Err(st);
    }
    if let Err(st) = actual_section_size.write_opt(size) {
        let _ = remove_port_section(port_id, sec_id);
        return Err(st);
    }
    Ok(STATUS_SUCCESS)
}

/// `NtAlpcDeletePortSection`: destroy an ALPC port section created by
/// `NtAlpcCreatePortSection`.
pub(crate) fn alpc_delete_port_section(
    rq: &Requestor<'_>,
    port_handle: Handle,
    _flags: u32,
    section_handle: UserVa,
) -> Result<NTSTATUS, NTSTATUS> {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    if remove_port_section(port_id, section_handle.as_u64()) {
        Ok(STATUS_SUCCESS)
    } else {
        Err(STATUS_NOT_FOUND)
    }
}

/// `NtAlpcCreateSectionView`: map a view of an ALPC port section into the
/// current process and fill `view_attributes`.
pub(crate) fn alpc_create_section_view(
    rq: &Requestor<'_>,
    port_handle: Handle,
    _flags: u32,
    view_attributes: UserInOut<'_, ALPC_DATA_VIEW_ATTR>,
) -> Result<NTSTATUS, NTSTATUS> {
    let Ok((_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(STATUS_INVALID_PORT_HANDLE);
    };
    if view_attributes.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (mut attr, attr_out) = view_attributes.read_for_write()?;
    let pending_view =
        map_alpc_section_into_current(port_id, attr.SectionHandle as u64, attr.ViewSize, false)?;
    attr.ViewBase = pending_view.view_ptr();
    attr.ViewSize = pending_view.size();
    attr_out.write(attr)?;
    let _ = pending_view.commit();
    Ok(STATUS_SUCCESS)
}

/// `NtAlpcDeleteSectionView`: unmap a view previously created by
/// `NtAlpcCreateSectionView`.
pub(crate) fn alpc_delete_section_view(
    rq: &Requestor<'_>,
    port_handle: Handle,
    _flags: u32,
    view_base: UserVa,
) -> Result<NTSTATUS, NTSTATUS> {
    if ref_port(rq, port_handle).is_err() {
        return Err(STATUS_INVALID_PORT_HANDLE);
    }
    if view_base.is_null() {
        return Ok(STATUS_SUCCESS);
    }
    crate::mm::view::unmap_view_of_section(rq, nk_ntabi::ob::Handle::CURRENT_PROCESS, view_base)
}

/// `NtAlpcCreateResourceReserve`: reserve a message resource slot on `port_handle`.
pub(crate) fn alpc_create_resource_reserve(
    rq: &Requestor<'_>,
    port_handle: Handle,
    _flags: u32,
    message_size: usize,
    resource_id: UserOut<'_, *mut c_void>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    let id = {
        let mut st = STATE.lock();
        let next_id = st.next_reserve_id;
        let Some(meta) = st.engine.port_meta_mut(port_id) else {
            return Err(STATUS_INVALID_PORT_HANDLE);
        };
        if meta.reserves.len() >= MAX_ALPC_RESERVES || meta.reserves.try_reserve(1).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        meta.reserves.push((next_id, message_size));
        st.next_reserve_id = next_id.wrapping_add(1).max(1);
        next_id
    };
    if let Err(st) = resource_id.write_opt(id as *mut c_void) {
        let mut lock = STATE.lock();
        if let Some(meta) = lock.engine.port_meta_mut(port_id) {
            meta.reserves.retain(|&(rid, _)| rid != id);
        }
        return Err(st);
    }
    Ok(STATUS_SUCCESS)
}

/// `NtAlpcDeleteResourceReserve`: release a resource reserve created by
/// `NtAlpcCreateResourceReserve`.
pub(crate) fn alpc_delete_resource_reserve(
    rq: &Requestor<'_>,
    port_handle: Handle,
    _flags: u32,
    resource_id: UserVa,
) -> Result<NTSTATUS, NTSTATUS> {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    let rid = resource_id.addr();
    let mut st = STATE.lock();
    if let Some(meta) = st.engine.port_meta_mut(port_id) {
        meta.reserves.retain(|&(id, _)| id != rid);
    }
    Ok(STATUS_SUCCESS)
}

/// `NtAlpcCreateSecurityContext`: capture the caller's token as an ALPC
/// security context handle, clamping `QoS.ImpersonationLevel` to the caller's
/// effective impersonation level.
pub(crate) fn alpc_create_security_context<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    _flags: u32,
    security_attribute: UserInOut<'s, ALPC_SECURITY_ATTR>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    if security_attribute.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (attr_cap, attr_out) = security_attribute.capture_for_write()?;
    let req_imp = if attr_cap.QoS.is_null() {
        nk_alpc::SECURITY_IMPERSONATION
    } else {
        attr_cap
            .nested_user_in(capture::fields::ALPC_SECURITY_ATTR_QOS)
            .read()?
            .ImpersonationLevel
            .min(3)
    };
    let mut attr = attr_cap.into_inner();
    // Capture caller's effective token and impersonation level ceiling so a
    // thread impersonating at `Anonymous` or `Identification` can never create
    // a security context claiming a higher impersonation level.
    let captured = capture_current_sender();
    let imp_level = req_imp.min(captured.effective_level);
    let tok_ref = captured.token;
    let insert_res: Result<usize, (NTSTATUS, Option<ObRef>)> = {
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
            return Err(status);
        }
    };
    attr.ContextHandle = ctx_id;
    if let Err(st) = attr_out.write(attr) {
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
        return Err(st);
    }
    Ok(STATUS_SUCCESS)
}

/// `NtAlpcDeleteSecurityContext`: delete an ALPC security context, dropping its
/// referenced token strictly outside `STATE.lock()`.
pub(crate) fn alpc_delete_security_context(
    rq: &Requestor<'_>,
    port_handle: Handle,
    _flags: u32,
    context_handle: UserVa,
) -> Result<NTSTATUS, NTSTATUS> {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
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
    Ok(STATUS_SUCCESS)
}

/// `NtAlpcRevokeSecurityContext`: revoke an ALPC security context.
pub(crate) fn alpc_revoke_security_context(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    context_handle: UserVa,
) -> Result<NTSTATUS, NTSTATUS> {
    alpc_delete_security_context(rq, port_handle, flags, context_handle)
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
