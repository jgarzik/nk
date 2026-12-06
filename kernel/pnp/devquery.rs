//! `\Device\DeviceApi\Dev\Query` (`ntoskrnl!PiDq*`): kernel-mode Device Query
//! engine backing Windows 10 `DevCreateObjectQuery` / `DevCreateObjectQueryEx`.
//!
//! Clients open `\Device\DeviceApi\Dev\Query` and issue:
//! - `IOCTL_DQ_QUERY_CREATE` (`0x0047_0000`, `METHOD_BUFFERED`): NDR v1
//!   serialized `DEV_QUERY_DATA` query parameters; returns a 16-byte
//!   `DEV_QUERY_NEXT_IOCTL_INFO` telling `cfgmgr32.dll` the next IOCTL code and
//!   output buffer size.
//! - `IOCTL_DQ_QUERY_GET_RESULT` (`0x0047_0007`, `METHOD_NEITHER`): drains
//!   queued `DEV_QUERY_RESULT_ACTION_DATA` events serialized as NDR64 type
//!   serialization v2 blocks, prefixed by the next `DEV_QUERY_NEXT_IOCTL_INFO`.
//! - `IOCTL_DQ_QUERY_WAIT` (`0x0047_0008`, `METHOD_BUFFERED`): pends
//!   asynchronously until a matching device is added, updated, or removed, then
//!   completes with a 16-byte `DEV_QUERY_NEXT_IOCTL_INFO` pointing to
//!   `0x0047_0007`.

use super::{node, registry};
use crate::io::irp;
use crate::ke::{Rank, SpinLock};
use crate::svc::capture;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::io::{DEVICE_OBJECT, IRP, SL_PENDING_RETURNED};
use nk_ntabi::status::{
    NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_CANCELLED, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

pub const IOCTL_DQ_QUERY_CREATE: u32 = 0x0047_0000;
pub const IOCTL_DQ_QUERY_GET_RESULT: u32 = 0x0047_0007;
pub const IOCTL_DQ_QUERY_WAIT: u32 = 0x0047_0008;

const DEV_OBJECT_TYPE_DEVICE: u32 = 3;
const DEV_QUERY_FLAG_UPDATE_RESULTS: u32 = 0x0000_0001;

const DEV_QUERY_STATE_ENUM_COMPLETED: u32 = 1;

const DEV_QUERY_RESULT_STATE_CHANGE: u32 = 0;
const DEV_QUERY_RESULT_ADD: u32 = 1;
const DEV_QUERY_RESULT_UPDATE: u32 = 2;
const DEV_QUERY_RESULT_REMOVE: u32 = 3;

const DEVPROP_OPERATOR_EQUALS: u32 = 0x0000_0002;
const DEVPROP_TYPE_GUID: u32 = 0x000D;

/// `DEVPKEY_Device_*` (`{a45c254e-df1c-4efd-8020-67d146a850e0}`).
const DEVICE_CATEGORY: [u8; 16] = [
    0x4E, 0x25, 0x5C, 0xA4, 0x1C, 0xDF, 0xFD, 0x4E, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0,
];

/// Fixed 64-byte NDR64 Type Serialization v2 common header (transfer syntax
/// `{71710533-beba-4937-8319-b5dbef9ccc36}` v1).
const NDR64_COMMON_HEADER: [u8; 64] = [
    0x02, 0x10, 0x40, 0x00, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0x33, 0x05, 0x71, 0x71, 0xBA, 0xBE, 0x37, 0x49,
    0x83, 0x19, 0xB5, 0xDB, 0xEF, 0x9C, 0xCC, 0x36, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[derive(Clone)]
enum QueryEvent {
    StateChange(u32),
    Device { action: u32, instance: String },
}

/// Maximum queued result events per `\Dev\Query` session.
const MAX_SESSION_EVENTS: usize = 512;
/// Maximum active `\Dev\Query` sessions across the system.
const MAX_SESSIONS: usize = 256;

struct QuerySession {
    file_obj: usize,
    object_type: u32,
    query_flags: u32,
    /// When non-empty, only devices whose `ClassGUID` equals one of these GUIDs match.
    class_guids: Vec<[u8; 16]>,
    seen: Vec<String>,
    queue: VecDeque<QueryEvent>,
    wait_irp: usize,
}

static SESSIONS: SpinLock<Vec<QuerySession>> = SpinLock::new(Rank::TableLeaf, Vec::new());

fn u32_at(buf: &[u8], off: usize) -> u32 {
    buf.get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn device_class_guid(instance: &str) -> Option<[u8; 16]> {
    let key = registry::enum_key(instance);
    if let Some(text) = registry::string(&key, "ClassGUID")
        && let Some(g) = nk_pnp::ids::guid_from_text(&text)
    {
        return Some(g);
    }
    node::by_instance(instance)
        .and_then(node::get)
        .and_then(|n| n.class)
        .and_then(|text| nk_pnp::ids::guid_from_text(&text))
}

fn matches_class_filter(class_guids: &[[u8; 16]], dev_class: Option<[u8; 16]>) -> bool {
    if class_guids.is_empty() {
        return true;
    }
    dev_class.is_some_and(|g| class_guids.contains(&g))
}

/// Parsed `DEV_QUERY_DATA` fields: `(object_type, query_flags, class_guids, has_unhandled_filter)`.
type ParsedQueryCreate = (u32, u32, Vec<[u8; 16]>, bool);

/// Parse NDR v1 serialized `DEV_QUERY_DATA` passed to `IOCTL_DQ_QUERY_CREATE`.
/// Returns `Ok((object_type, query_flags, class_guids, has_unhandled_filter))`
/// or `Err(STATUS_NOT_SUPPORTED)` when the caller requests property projection
/// (`cRequestedProperties > 0`) that is not yet serialized.
fn parse_query_create(buf: &[u8]) -> Result<ParsedQueryCreate, NTSTATUS> {
    if buf.len() < 0x58 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let object_type = u32_at(buf, 0x24);
    let query_flags = u32_at(buf, 0x34);
    let req_prop_count = u32_at(buf, 0x40);
    if req_prop_count != 0 {
        return Err(nk_ntabi::status::STATUS_NOT_SUPPORTED);
    }
    let filter_count = u32_at(buf, 0x48) as usize;
    let filter_ref = u32_at(buf, 0x4C);
    let mut class_guids = Vec::new();
    let mut has_unhandled_filter = false;
    if filter_ref != 0 && filter_count > 0 {
        if filter_count > 64 {
            return Err(nk_ntabi::status::STATUS_NOT_SUPPORTED);
        }
        let entries_off = 0x5Cusize;
        let stride = 44usize;
        let Some(entries_end) = entries_off.checked_add(
            filter_count
                .checked_mul(stride)
                .ok_or(STATUS_INVALID_PARAMETER)?,
        ) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        if entries_end > buf.len() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut deferred = entries_end;
        for i in 0..filter_count {
            let off = entries_off + i * stride;
            let op = u32_at(buf, off);
            let mut fmtid = [0u8; 16];
            fmtid.copy_from_slice(&buf[off + 4..off + 20]);
            let pid = u32_at(buf, off + 20);
            let locale_ref = u32_at(buf, off + 28);
            let prop_type = u32_at(buf, off + 32);
            let buf_size = u32_at(buf, off + 36) as usize;
            let buf_ref = u32_at(buf, off + 40);
            if locale_ref != 0 {
                if deferred.saturating_add(12) > buf.len() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let actual = u32_at(buf, deferred + 8) as usize;
                let step = actual
                    .checked_mul(2)
                    .and_then(|b| deferred.checked_add(12)?.checked_add(b))
                    .and_then(|e| e.checked_add(3))
                    .map(|e| e & !3)
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                if step > buf.len() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                deferred = step;
            }
            if buf_ref != 0 {
                if deferred.saturating_add(4) > buf.len() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let count = u32_at(buf, deferred) as usize;
                let data_off = deferred + 4;
                let data_end = data_off
                    .checked_add(count)
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                if data_end > buf.len() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if op == DEVPROP_OPERATOR_EQUALS
                    && fmtid == DEVICE_CATEGORY
                    && pid == 10
                    && prop_type == DEVPROP_TYPE_GUID
                    && buf_size == 16
                    && count >= 16
                {
                    let mut g = [0u8; 16];
                    g.copy_from_slice(&buf[data_off..data_off + 16]);
                    if !class_guids.contains(&g) {
                        class_guids.push(g);
                    }
                } else {
                    has_unhandled_filter = true;
                }
                deferred = data_end.checked_add(3).ok_or(STATUS_INVALID_PARAMETER)? & !3;
            } else if !matches!(op, 0x0030_0000 | 0x0040_0000 | 0x0010_0000 | 0x0020_0000) {
                has_unhandled_filter = true;
            }
        }
    }
    Ok((object_type, query_flags, class_guids, has_unhandled_filter))
}

fn next_info_bytes(code: u32, out_len: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&code.to_le_bytes());
    b[4..8].copy_from_slice(&out_len.to_le_bytes());
    b
}

fn serialize_event(ev: &QueryEvent, out: &mut Vec<u8>) {
    match ev {
        QueryEvent::StateChange(state) => {
            // 16-byte NDR64 block header (len = 0x20) + 32-byte payload.
            out.extend_from_slice(&32u64.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&0x0002_0000u64.to_le_bytes());
            out.extend_from_slice(&u64::from(DEV_QUERY_RESULT_STATE_CHANGE).to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes()); // union arm: State
            out.extend_from_slice(&u64::from(*state).to_le_bytes());
        }
        QueryEvent::Device { action, instance } => {
            let units: Vec<u16> = instance.encode_utf16().chain([0]).collect();
            let char_count = units.len() as u64;
            let raw_bytes = units.len() * 2;
            // NDR64 Type Serialization v2 requires every pickled block to be
            // 16-byte aligned (`80` is already 16-byte aligned).
            let padded_bytes = (raw_bytes + 15) & !15;
            let block_len = (80 + padded_bytes) as u64;
            out.extend_from_slice(&block_len.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&0x0002_0000u64.to_le_bytes()); // ActionData ref
            out.extend_from_slice(&u64::from(*action).to_le_bytes());
            out.extend_from_slice(&1u64.to_le_bytes()); // union arm: DeviceObject
            out.extend_from_slice(&u64::from(DEV_OBJECT_TYPE_DEVICE).to_le_bytes());
            out.extend_from_slice(&0x0002_0000u64.to_le_bytes()); // pszObjectId ref
            out.extend_from_slice(&0u64.to_le_bytes()); // cPropertyCount
            out.extend_from_slice(&0u64.to_le_bytes()); // pProperties
            out.extend_from_slice(&char_count.to_le_bytes()); // max_count
            out.extend_from_slice(&0u64.to_le_bytes()); // offset
            out.extend_from_slice(&char_count.to_le_bytes()); // actual_count
            for u in units {
                out.extend_from_slice(&u.to_le_bytes());
            }
            for _ in raw_bytes..padded_bytes {
                out.push(0);
            }
        }
    }
}

fn event_serialized_len(ev: &QueryEvent) -> usize {
    match ev {
        QueryEvent::StateChange(_) => 16 + 32,
        QueryEvent::Device { instance, .. } => {
            let raw_bytes = (instance.encode_utf16().count() + 1) * 2;
            let padded_bytes = (raw_bytes + 15) & !15;
            16 + 80 + padded_bytes
        }
    }
}

/// Cancel routine for a pended `IOCTL_DQ_QUERY_WAIT` (`0x0047_0008`) IRP.
///
/// # Safety
/// Called by `IoCancelIrp` with the global cancel spin lock held.
unsafe extern "C" fn cancel_wait_irp(_dev: *mut DEVICE_OBJECT, req: *mut IRP) {
    // SAFETY: `IoCancelIrp` holds the cancel spin lock on entry.
    unsafe {
        irp::IoReleaseCancelSpinLock((*req).CancelIrql);
    }
    let addr = req as usize;
    {
        let mut sessions = SESSIONS.lock();
        for s in sessions.iter_mut() {
            if s.wait_irp == addr {
                s.wait_irp = 0;
            }
        }
    }
    // SAFETY: caller owns `req` after taking it out of the cancel routine slot.
    unsafe {
        (*req).IoStatus.Status = STATUS_CANCELLED;
        (*req).IoStatus.Information = 0;
        irp::IofCompleteRequest(req, 0);
    }
}

/// Complete a pended `IOCTL_DQ_QUERY_WAIT` IRP with a 16-byte
/// `DEV_QUERY_NEXT_IOCTL_INFO` pointing to `IOCTL_DQ_QUERY_GET_RESULT`.
fn complete_wait_ready(irp_addr: usize, next_buf_size: u32) {
    let req = core::ptr::with_exposed_provenance_mut::<IRP>(irp_addr);
    // SAFETY: `req` was detached from `SESSIONS` with its cancel routine cleared.
    unsafe {
        let sys_buf = (*req).SystemBuffer.cast::<u8>();
        if !sys_buf.is_null() {
            let hdr = next_info_bytes(IOCTL_DQ_QUERY_GET_RESULT, next_buf_size.max(0x1000));
            core::ptr::copy_nonoverlapping(hdr.as_ptr(), sys_buf, 16);
        }
        (*req).IoStatus.Status = STATUS_SUCCESS;
        (*req).IoStatus.Information = 16;
        irp::IofCompleteRequest(req, 0);
    }
}

/// Handle `IRP_MJ_DEVICE_CONTROL` for `\Device\DeviceApi\Dev\Query` IOCTLs.
/// Returns `Some((status, info))` to complete synchronously, or `None` when the
/// IRP has been pended (`STATUS_PENDING`).
///
/// # Safety
/// `req` is a live IRP dispatched to `\Device\DeviceApi`.
pub unsafe fn ioctl(
    req: *mut IRP,
    code: u32,
    in_len: u32,
    out_len: u32,
    sys_buf: *mut c_void,
    user_out: *mut u8,
) -> Option<(NTSTATUS, usize)> {
    // SAFETY: `req` is a live IRP; `CurrentStackLocation` is valid.
    let file_obj = unsafe { (*(*req).CurrentStackLocation).FileObject as usize };
    if file_obj == 0 {
        return Some((STATUS_INVALID_HANDLE, 0));
    }
    match code {
        IOCTL_DQ_QUERY_CREATE => {
            if sys_buf.is_null() || out_len < 16 || in_len < 0x58 {
                return Some((STATUS_INVALID_PARAMETER, 0));
            }
            let mut in_copy = Vec::new();
            if in_copy.try_reserve_exact(in_len as usize).is_err() {
                return Some((nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES, 0));
            }
            in_copy.resize(in_len as usize, 0);
            // SAFETY: `sys_buf` is a kernel buffered-I/O buffer of at least `in_len` bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    sys_buf.cast::<u8>(),
                    in_copy.as_mut_ptr(),
                    in_len as usize,
                );
            }
            let (object_type, query_flags, class_guids, has_unhandled) =
                match parse_query_create(&in_copy) {
                    Ok(v) => v,
                    Err(st) => return Some((st, 0)),
                };
            if has_unhandled && class_guids.is_empty() {
                return Some((nk_ntabi::status::STATUS_NOT_SUPPORTED, 0));
            }

            let mut queue = VecDeque::new();
            let mut seen = Vec::new();
            if object_type == DEV_OBJECT_TYPE_DEVICE {
                let mut matches = Vec::new();
                for pdo in node::all() {
                    if let Some(found) = node::get(pdo) {
                        if found.instance.is_empty() {
                            continue;
                        }
                        if matches_class_filter(&class_guids, device_class_guid(&found.instance)) {
                            matches.push(found.instance);
                        }
                    }
                }
                matches.sort_by_key(|a| a.to_ascii_uppercase());
                for inst in matches {
                    if queue.len() + 1 >= MAX_SESSION_EVENTS {
                        break;
                    }
                    seen.push(inst.clone());
                    queue.push_back(QueryEvent::Device {
                        action: DEV_QUERY_RESULT_ADD,
                        instance: inst,
                    });
                }
            }
            queue.push_back(QueryEvent::StateChange(DEV_QUERY_STATE_ENUM_COMPLETED));

            let needed: usize = 16 + 64 + queue.iter().map(event_serialized_len).sum::<usize>();
            let next_len = (needed as u32).max(0x1000);
            let mut old_wait = 0usize;
            let inserted = {
                let mut sessions = SESSIONS.lock();
                if let Some(pos) = sessions.iter().position(|s| s.file_obj == file_obj) {
                    let old = sessions.remove(pos);
                    if old.wait_irp != 0 {
                        let old_req = core::ptr::with_exposed_provenance_mut::<IRP>(old.wait_irp);
                        // SAFETY: `old_req` is a live pended IRP; SeqCst pairs with `IoCancelIrp` Dekker.
                        let took = unsafe {
                            (*old_req)
                                .CancelRoutine
                                .swap(core::ptr::null_mut(), Ordering::SeqCst)
                        };
                        if !took.is_null() {
                            old_wait = old.wait_irp;
                        }
                    }
                } else if sessions.len() >= MAX_SESSIONS {
                    return Some((nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES, 0));
                }
                if sessions.try_reserve(1).is_err() {
                    false
                } else {
                    sessions.push(QuerySession {
                        file_obj,
                        object_type,
                        query_flags,
                        class_guids,
                        seen,
                        queue,
                        wait_irp: 0,
                    });
                    true
                }
            };
            // Always complete any detached `old_wait` IRP even if `try_reserve`
            // failed, so a pended waiter can never hang forever.
            if old_wait != 0 {
                let old_req = core::ptr::with_exposed_provenance_mut::<IRP>(old_wait);
                // SAFETY: detached pended IRP with cancel routine cleared.
                unsafe {
                    (*old_req).IoStatus.Status = STATUS_CANCELLED;
                    (*old_req).IoStatus.Information = 0;
                    irp::IofCompleteRequest(old_req, 0);
                }
            }
            if !inserted {
                return Some((nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES, 0));
            }

            let hdr = next_info_bytes(IOCTL_DQ_QUERY_GET_RESULT, next_len);
            // SAFETY: `sys_buf` is valid for `out_len >= 16` bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(hdr.as_ptr(), sys_buf.cast::<u8>(), 16);
            }
            Some((STATUS_SUCCESS, 16))
        }
        IOCTL_DQ_QUERY_GET_RESULT => {
            if user_out.is_null() || out_len < 16 {
                return Some((STATUS_BUFFER_TOO_SMALL, 0));
            }
            // SAFETY: `req` is a live IRP.
            let mode = unsafe { crate::io::irp::requestor_mode(req) };
            let max_out = out_len as usize;
            let (batch, more_len, update_results) = {
                let mut sessions = SESSIONS.lock();
                let Some(s) = sessions.iter_mut().find(|s| s.file_obj == file_obj) else {
                    return Some((STATUS_INVALID_HANDLE, 0));
                };
                if s.queue.is_empty() {
                    (
                        Vec::new(),
                        0u32,
                        (s.query_flags & DEV_QUERY_FLAG_UPDATE_RESULTS) != 0,
                    )
                } else {
                    let mut taken = Vec::new();
                    let mut used = 16 + 64;
                    while let Some(front) = s.queue.front() {
                        let need = event_serialized_len(front);
                        if used + need > max_out {
                            if taken.is_empty() {
                                // Caller buffer too small even for a single event.
                                let req_sz = (used + need) as u32;
                                return Some((STATUS_BUFFER_TOO_SMALL, req_sz as usize));
                            }
                            break;
                        }
                        used += need;
                        if let Some(ev) = s.queue.pop_front() {
                            taken.push(ev);
                        }
                    }
                    let rem: usize = s.queue.iter().map(event_serialized_len).sum();
                    let rem_len = if rem > 0 {
                        ((16 + 64 + rem) as u32).max(0x1000)
                    } else {
                        0
                    };
                    (
                        taken,
                        rem_len,
                        (s.query_flags & DEV_QUERY_FLAG_UPDATE_RESULTS) != 0,
                    )
                }
            };

            let mut out = Vec::new();
            let hdr = if more_len > 0 {
                next_info_bytes(IOCTL_DQ_QUERY_GET_RESULT, more_len)
            } else if update_results {
                next_info_bytes(IOCTL_DQ_QUERY_WAIT, 16)
            } else {
                next_info_bytes(0, 0)
            };
            out.extend_from_slice(&hdr);
            if !batch.is_empty() {
                out.extend_from_slice(&NDR64_COMMON_HEADER);
                for ev in &batch {
                    serialize_event(ev, &mut out);
                }
            }
            // SAFETY: fault-protected copy to caller `UserBuffer` under authoritative IRP mode.
            let copy_res = unsafe {
                capture::UserOutBuf::new_result(
                    user_out,
                    Ok(max_out),
                    &capture::Requestor::from_mode(mode),
                )
                .copy_from_slice(&out)
            };
            if copy_res.is_err() {
                // Restore dequeued events on copy-out fault so none are lost.
                if !batch.is_empty() {
                    let mut sessions = SESSIONS.lock();
                    if let Some(s) = sessions.iter_mut().find(|s| s.file_obj == file_obj) {
                        for ev in batch.into_iter().rev() {
                            s.queue.push_front(ev);
                        }
                    }
                }
                return Some((nk_ntabi::status::STATUS_ACCESS_VIOLATION, 0));
            }
            Some((STATUS_SUCCESS, out.len()))
        }
        IOCTL_DQ_QUERY_WAIT => {
            if sys_buf.is_null() || out_len < 16 {
                return Some((STATUS_BUFFER_TOO_SMALL, 0));
            }
            let mut sessions = SESSIONS.lock();
            let Some(s) = sessions.iter_mut().find(|s| s.file_obj == file_obj) else {
                return Some((STATUS_INVALID_HANDLE, 0));
            };
            if s.wait_irp != 0 {
                return Some((nk_ntabi::status::STATUS_INVALID_DEVICE_REQUEST, 0));
            }
            if !s.queue.is_empty() {
                let needed: usize =
                    16 + 64 + s.queue.iter().map(event_serialized_len).sum::<usize>();
                let hdr = next_info_bytes(IOCTL_DQ_QUERY_GET_RESULT, (needed as u32).max(0x1000));
                drop(sessions);
                // SAFETY: `sys_buf` is valid for `out_len >= 16` bytes.
                unsafe {
                    core::ptr::copy_nonoverlapping(hdr.as_ptr(), sys_buf.cast::<u8>(), 16);
                }
                return Some((STATUS_SUCCESS, 16));
            }
            if (s.query_flags & DEV_QUERY_FLAG_UPDATE_RESULTS) == 0 {
                let hdr = next_info_bytes(0, 0);
                drop(sessions);
                // SAFETY: `sys_buf` is valid for `out_len >= 16` bytes.
                unsafe {
                    core::ptr::copy_nonoverlapping(hdr.as_ptr(), sys_buf.cast::<u8>(), 16);
                }
                return Some((STATUS_SUCCESS, 16));
            }
            // Pend IRP with cancel routine (`IoMarkIrpPending` + `IoSetCancelRoutine`).
            // Once `SL_PENDING_RETURNED` is set, WDM requires returning `STATUS_PENDING`
            // (`None`) even if the IRP is already cancelled and completed immediately.
            // SAFETY: `req` is a live IRP being pended.
            let cancelled_now = unsafe {
                (*(*req).CurrentStackLocation).Control |= SL_PENDING_RETURNED;
                // SeqCst: pairs with `IoCancelIrp`'s store(Cancel)/swap(CancelRoutine) Dekker.
                (*req)
                    .CancelRoutine
                    .swap(cancel_wait_irp as *mut c_void, Ordering::SeqCst);
                // SeqCst: pairs with `IoCancelIrp`'s store(Cancel)/swap(CancelRoutine) Dekker.
                irp::cancel_flag(req).load(Ordering::SeqCst) != 0
                    && !(*req)
                        .CancelRoutine
                        .swap(core::ptr::null_mut(), Ordering::SeqCst)
                        .is_null()
            };
            if cancelled_now {
                drop(sessions);
                // SAFETY: `req` was marked pending and its cancel routine was reclaimed.
                unsafe {
                    (*req).IoStatus.Status = STATUS_CANCELLED;
                    (*req).IoStatus.Information = 0;
                    irp::IofCompleteRequest(req, 0);
                }
                return None;
            }
            s.wait_irp = req as usize;
            None
        }
        _ => Some((nk_ntabi::status::STATUS_NOT_SUPPORTED, 0)),
    }
}

/// Notify all active `\Device\DeviceApi\Dev\Query` update sessions that device
/// `instance` was added or had its properties/status updated.
pub fn notify_device_changed(instance: &str) {
    if instance.is_empty() {
        return;
    }
    let dev_class = device_class_guid(instance);
    let mut ready: Vec<(usize, u32)> = Vec::new();
    {
        let mut sessions = SESSIONS.lock();
        for s in sessions.iter_mut() {
            if s.object_type != DEV_OBJECT_TYPE_DEVICE
                || (s.query_flags & DEV_QUERY_FLAG_UPDATE_RESULTS) == 0
            {
                continue;
            }
            if !matches_class_filter(&s.class_guids, dev_class) {
                continue;
            }
            let already = s.seen.iter().any(|e| e.eq_ignore_ascii_case(instance));
            let action = if already {
                DEV_QUERY_RESULT_UPDATE
            } else if s.seen.len() < MAX_SESSION_EVENTS && s.seen.try_reserve(1).is_ok() {
                s.seen.push(String::from(instance));
                DEV_QUERY_RESULT_ADD
            } else {
                DEV_QUERY_RESULT_UPDATE
            };
            if s.queue.len() < MAX_SESSION_EVENTS && s.queue.try_reserve(1).is_ok() {
                s.queue.push_back(QueryEvent::Device {
                    action,
                    instance: String::from(instance),
                });
            }
            // Reserve slot in `ready` BEFORE clearing `CancelRoutine` and
            // detaching `wait_irp`, so an OOM can never drop a detached IRP
            // and hang the waiter forever.
            if s.wait_irp != 0 && ready.try_reserve(1).is_ok() {
                let req = core::ptr::with_exposed_provenance_mut::<IRP>(s.wait_irp);
                // SAFETY: `req` is a live pended IRP in `SESSIONS`; SeqCst pairs with `IoCancelIrp` Dekker.
                let took = unsafe {
                    (*req)
                        .CancelRoutine
                        .swap(core::ptr::null_mut(), Ordering::SeqCst)
                };
                if !took.is_null() {
                    let irp_addr = s.wait_irp;
                    s.wait_irp = 0;
                    let needed: usize =
                        16 + 64 + s.queue.iter().map(event_serialized_len).sum::<usize>();
                    ready.push((irp_addr, (needed as u32).max(0x1000)));
                }
            }
        }
    }
    for (irp_addr, sz) in ready {
        complete_wait_ready(irp_addr, sz);
    }
}

/// Notify all active `\Device\DeviceApi\Dev\Query` update sessions that device
/// `instance` was removed (`DEV_QUERY_RESULT_REMOVE`).
pub fn notify_device_removed(instance: &str) {
    if instance.is_empty() {
        return;
    }
    let dev_class = device_class_guid(instance);
    let mut ready: Vec<(usize, u32)> = Vec::new();
    {
        let mut sessions = SESSIONS.lock();
        for s in sessions.iter_mut() {
            if s.object_type != DEV_OBJECT_TYPE_DEVICE
                || (s.query_flags & DEV_QUERY_FLAG_UPDATE_RESULTS) == 0
            {
                continue;
            }
            if !matches_class_filter(&s.class_guids, dev_class) {
                continue;
            }
            let Some(pos) = s.seen.iter().position(|e| e.eq_ignore_ascii_case(instance)) else {
                continue;
            };
            s.seen.swap_remove(pos);
            if s.queue.len() < MAX_SESSION_EVENTS && s.queue.try_reserve(1).is_ok() {
                s.queue.push_back(QueryEvent::Device {
                    action: DEV_QUERY_RESULT_REMOVE,
                    instance: String::from(instance),
                });
            }
            if s.wait_irp != 0 && ready.try_reserve(1).is_ok() {
                let req = core::ptr::with_exposed_provenance_mut::<IRP>(s.wait_irp);
                // SAFETY: `req` is a live pended IRP in `SESSIONS`; SeqCst pairs with `IoCancelIrp` Dekker.
                let took = unsafe {
                    (*req)
                        .CancelRoutine
                        .swap(core::ptr::null_mut(), Ordering::SeqCst)
                };
                if !took.is_null() {
                    let irp_addr = s.wait_irp;
                    s.wait_irp = 0;
                    let needed: usize =
                        16 + 64 + s.queue.iter().map(event_serialized_len).sum::<usize>();
                    ready.push((irp_addr, (needed as u32).max(0x1000)));
                }
            }
        }
    }
    for (irp_addr, sz) in ready {
        complete_wait_ready(irp_addr, sz);
    }
}

/// Remove any query session owned by `file_obj` and cancel its pending wait IRP.
pub fn cleanup_file(file_obj: usize) {
    if file_obj == 0 {
        return;
    }
    let mut cancel_addr = 0usize;
    {
        let mut sessions = SESSIONS.lock();
        if let Some(pos) = sessions.iter().position(|s| s.file_obj == file_obj) {
            let old = sessions.remove(pos);
            if old.wait_irp != 0 {
                let req = core::ptr::with_exposed_provenance_mut::<IRP>(old.wait_irp);
                // SAFETY: `req` is a live pended IRP; SeqCst pairs with `IoCancelIrp` Dekker.
                let took = unsafe {
                    (*req)
                        .CancelRoutine
                        .swap(core::ptr::null_mut(), Ordering::SeqCst)
                };
                if !took.is_null() {
                    cancel_addr = old.wait_irp;
                }
            }
        }
    }
    if cancel_addr != 0 {
        let req = core::ptr::with_exposed_provenance_mut::<IRP>(cancel_addr);
        // SAFETY: detached pended IRP with cancel routine cleared.
        unsafe {
            (*req).IoStatus.Status = STATUS_CANCELLED;
            (*req).IoStatus.Information = 0;
            irp::IofCompleteRequest(req, 0);
        }
    }
}
