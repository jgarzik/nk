//! User-mode ETW trace sessions, provider registrations, enablement
//! notifications, and real-time event delivery (`NtTraceControl`, `NtTraceEvent`).

#![allow(non_snake_case)]

use crate::ex::pushlock::PushLock;
use crate::ke::wait;
use crate::ob::handle;
use crate::ob::object::{self, ObRef, TypeProcedures};
use crate::svc::capture;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_PARAMETER, STATUS_MORE_ENTRIES, STATUS_NO_MORE_ENTRIES,
    STATUS_OBJECT_NAME_COLLISION, STATUS_SUCCESS, STATUS_WMI_INSTANCE_NOT_FOUND,
};

/// Maximum concurrent ETW trace sessions (Windows default: 64, IDs `1..=63`).
const MAX_SESSIONS: usize = 64;
/// Maximum concurrent real-time ETW consumers.
const MAX_CONSUMERS: usize = 64;
/// Maximum tracked provider enablement entries.
const MAX_ENABLES: usize = 512;
/// Maximum user-mode provider registrations.
const MAX_REGS: usize = 4096;
/// Maximum per-process notification queues.
const MAX_PROCS: usize = 512;
/// Maximum consumer `ReserveBufferSpace` size (64 MiB).
const MAX_RESERVE_SIZE: u32 = 64 * 1024 * 1024;
/// Maximum ETW session buffer size in KiB (16 MiB).
const MAX_BUFFER_SIZE_KB: u32 = 16 * 1024;
/// Fixed header size of `WMI_LOGGER_INFORMATION` on x64/arm64.
const WMI_LOGGER_INFO_SIZE: usize = 0xB0;
/// Fixed size of `ETW_REALTIME_CONNECT_CONTEXT` on Windows 10 x64/arm64.
const REALTIME_CONNECT_SIZE: usize = 0x60;
/// Fixed size of `ETW_REGISTER_GUID` (`op = 15`) on Windows 10 x64/arm64.
const REGISTER_GUID_SIZE: usize = 0xA0;
/// Fixed size of `ETW_NOTIFICATION_HEADER`.
const NOTIFICATION_HEADER_SIZE: usize = 0x48;
/// Minimum size of an `EtwNotificationTypeEnable` packet (`0x48 + 0x30`).
const ENABLE_PACKET_MIN_SIZE: usize = 0x78;
/// `STATUS_ALREADY_REGISTERED` (`0xC0000718`).
const STATUS_ALREADY_REGISTERED: NTSTATUS = 0xC000_0718u32 as i32;
/// `WMI_BUFFER_HEADER` size (72 bytes).
const WMI_BUFFER_HEADER_SIZE: usize = 0x48;
/// `EVENT_HEADER` size (80 bytes).
const EVENT_HEADER_SIZE: usize = 0x50;

/// `NtTraceControl` function codes (`ETWTRACECONTROLCODE`).
const ETW_START_LOGGER: u32 = 1;
const ETW_STOP_LOGGER: u32 = 2;
const ETW_QUERY_LOGGER: u32 = 3;
const ETW_UPDATE_LOGGER: u32 = 4;
const ETW_FLUSH_LOGGER: u32 = 5;
const ETW_REALTIME_CONNECT: u32 = 11;
const ETW_REALTIME_DISCONNECT_BY_HANDLE: u32 = 14;
const ETW_REGISTER_UM_GUID: u32 = 15;
const ETW_RECEIVE_NOTIFICATION: u32 = 16;
const ETW_SEND_NOTIFICATION: u32 = 17;
const ETW_REGISTER_PROC_EVENT: u32 = 27;
const ETW_GET_MAX_LOGGERS: u32 = 42;

/// `ETW_NOTIFICATION_TYPE`: provider enable/disable notification.
const ETW_NOTIFICATION_TYPE_ENABLE: u32 = 3;

/// Body of an `ETW_REG_TYPE` kernel object.
#[repr(C)]
struct EtwRegObject {
    reg_id: u64,
}

/// Body of an `ETW_CONSUMER_TYPE` kernel object backing `RealTimeConnectHandle`.
#[repr(C)]
struct EtwConsumerObject {
    consumer_id: u64,
}

/// Owned object reference (`EVENT_TYPE` or `PROCESS_TYPE`) stored under `TRACE_STATE`.
struct OwnedObRef<T = crate::ob::object::Untyped>(usize, core::marker::PhantomData<fn() -> T>);

impl OwnedObRef {
    fn from_obref(r: ObRef) -> Self {
        Self(r.into_raw().expose_provenance(), core::marker::PhantomData)
    }

    fn clone_obref(&self) -> ObRef {
        // SAFETY: `self.0` holds a live referenced object under `TRACE_STATE`.
        unsafe { ObRef::new(core::ptr::with_exposed_provenance_mut(self.0)) }
    }
}

impl<T: object::TypedBody> OwnedObRef<T> {
    fn from_typed(r: ObRef<T>) -> Self {
        Self(
            r.into_typed_raw().expose_provenance(),
            core::marker::PhantomData,
        )
    }

    fn clone_typed(&self) -> ObRef<T> {
        // SAFETY: `self.0` holds a live referenced `T::TYPE` object under `TRACE_STATE`.
        unsafe { ObRef::new_typed(core::ptr::with_exposed_provenance_mut(self.0)) }
    }
}

impl<T> Drop for OwnedObRef<T> {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: owns one reference from `ObRef::into_raw`.
            unsafe {
                crate::ob::object::dereference(core::ptr::with_exposed_provenance_mut(self.0))
            };
        }
    }
}

#[allow(dead_code)]
struct RealtimeConsumer {
    consumer_id: u64,
    pid: u64,
    logger_id: u16,
    process: OwnedObRef<crate::ps::process::Process>,
    reserve_ptr: u64,
    reserve_size: u32,
    bitmap_ptr: u64,
    buffer_list_head_ptr: u64,
    buffer_count_ptr: u64,
    events_lost_ptr: u64,
    buffers_lost_ptr: u64,
    disconnect_event: Option<OwnedObRef>,
    data_available_event: Option<OwnedObRef>,
    seq: u64,
}

struct TraceSession {
    logger_id: u16,
    owner_pid: u64,
    name_u16: Vec<u16>,
    name_lower: String,
    log_file_u16: Vec<u16>,
    guid: [u8; 16],
    client_context: u32,
    buffer_size_kb: u32,
    min_buffers: u32,
    max_buffers: u32,
    max_file_size: u32,
    log_file_mode: u32,
    flush_timer: u32,
    enable_flags: u32,
    age_limit: i32,
    buffers_written: u32,
    events_lost: u32,
}

#[derive(Clone, Copy)]
struct EnableEntry {
    guid: [u8; 16],
    logger_id: u16,
    is_enabled: u32,
    level: u8,
    enable_property: u32,
    match_any: u64,
    match_all: u64,
}

struct UserRegEntry {
    reg_id: u64,
    pid: u64,
    guid: [u8; 16],
    reg_index: u32,
}

struct ProcNotifState {
    pid: u64,
    event: Option<OwnedObRef>,
    queue: VecDeque<Vec<u8>>,
}

struct TraceState {
    sessions: Vec<TraceSession>,
    consumers: Vec<RealtimeConsumer>,
    enables: Vec<EnableEntry>,
    regs: Vec<UserRegEntry>,
    procs: Vec<ProcNotifState>,
}

impl TraceState {
    const fn new() -> Self {
        Self {
            sessions: Vec::new(),
            consumers: Vec::new(),
            enables: Vec::new(),
            regs: Vec::new(),
            procs: Vec::new(),
        }
    }

    fn alloc_logger_id(&self) -> Option<u16> {
        (1..(MAX_SESSIONS as u16)).find(|&id| !self.sessions.iter().any(|s| s.logger_id == id))
    }

    fn find_session_idx(&self, logger_id: u16, name_lower: &str, guid: &[u8; 16]) -> Option<usize> {
        if !name_lower.is_empty() {
            return self
                .sessions
                .iter()
                .position(|s| s.name_lower == name_lower);
        }
        if logger_id != 0 {
            return self.sessions.iter().position(|s| s.logger_id == logger_id);
        }
        if *guid != [0u8; 16] {
            return self.sessions.iter().position(|s| s.guid == *guid);
        }
        None
    }

    fn try_proc_entry_mut(&mut self, pid: u64) -> Option<&mut ProcNotifState> {
        if let Some(pos) = self.procs.iter().position(|p| p.pid == pid) {
            return Some(&mut self.procs[pos]);
        }
        if self.procs.len() >= MAX_PROCS || self.procs.try_reserve(1).is_err() {
            return None;
        }
        self.procs.push(ProcNotifState {
            pid,
            event: None,
            queue: VecDeque::new(),
        });
        let last = self.procs.len() - 1;
        Some(&mut self.procs[last])
    }
}

static TRACE_STATE: PushLock<TraceState> = PushLock::ranked(
    crate::ex::pushlock::PassiveRank::EtwState,
    TraceState::new(),
);
/// Serializes cross-process real-time buffer allocation and delivery.
/// Never acquired while holding `TRACE_STATE`.
static DELIVERY_LOCK: PushLock<()> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::EtwDelivery, ());
static NEXT_CONSUMER_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_REG_ID: AtomicU64 = AtomicU64::new(1);

/// Delete procedure for `ETW_REG_TYPE`: removes the provider registration.
///
/// # Safety
/// `obj` is a live `ETW_REG_TYPE` object body being deleted by the object manager.
unsafe extern "C" fn delete_etw_reg(obj: *mut c_void) {
    // SAFETY: `obj` is a live `ETW_REG_TYPE` body being torn down.
    let reg_id = unsafe { (*obj.cast::<EtwRegObject>()).reg_id };
    let mut g = TRACE_STATE.lock();
    g.regs.retain(|r| r.reg_id != reg_id);
    if g.regs.is_empty() {
        g.regs.shrink_to_fit();
    }
}

/// Delete procedure for `ETW_CONSUMER_TYPE`: disconnects the real-time consumer
/// when its `RealTimeConnectHandle` is closed (`NtClose` or process exit).
///
/// # Safety
/// `obj` is a live `ETW_CONSUMER_TYPE` object body being deleted by the object manager.
unsafe extern "C" fn delete_etw_consumer(obj: *mut c_void) {
    // SAFETY: `obj` is a live `ETW_CONSUMER_TYPE` body being torn down.
    let consumer_id = unsafe { (*obj.cast::<EtwConsumerObject>()).consumer_id };
    let (removed, wake) = {
        let _delivery_guard = DELIVERY_LOCK.lock();
        let mut g = TRACE_STATE.lock();
        if let Some(pos) = g
            .consumers
            .iter()
            .position(|c| c.consumer_id == consumer_id)
        {
            let c = g.consumers.swap_remove(pos);
            let ev = c.disconnect_event.as_ref().map(OwnedObRef::clone_obref);
            if g.consumers.is_empty() {
                g.consumers.shrink_to_fit();
            }
            (Some(c), ev)
        } else {
            (None, None)
        }
    };
    drop(removed);
    if let Some(ev) = wake {
        signal_events(alloc::vec![ev]);
    }
}

/// Register `ETW_REG_TYPE` and `ETW_CONSUMER_TYPE` object procedures during boot.
pub fn init() {
    object::ETW_REG_TYPE.register_procedures(TypeProcedures {
        delete: Some(delete_etw_reg),
        ..TypeProcedures::default()
    });
    object::ETW_CONSUMER_TYPE.register_procedures(TypeProcedures {
        delete: Some(delete_etw_consumer),
        ..TypeProcedures::default()
    });
}

fn signal_events(events: Vec<ObRef>) {
    for ev in events {
        // SAFETY: `ev` is a live referenced `EVENT_TYPE` whose body starts with `KEVENT`.
        unsafe { wait::KeSetEvent(ev.body().cast::<KEVENT>(), 0, 0) };
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Extract a `UNICODE_STRING` at `us_off` inside `WMI_LOGGER_INFORMATION`.
///
/// # Safety
/// Any external buffer pointer in `in_bytes` must satisfy `mode` (user pointers
/// are probed via `capture::capture_bytes`).
unsafe fn read_logger_string(
    in_bytes: &[u8],
    in_base_addr: usize,
    us_off: usize,
    mode: i8,
) -> Vec<u16> {
    if in_bytes.len() < us_off + 16 {
        return Vec::new();
    }
    let byte_len = (read_u16_le(in_bytes, us_off) as usize) & !1;
    let buf_ptr = read_u64_le(in_bytes, us_off + 8) as usize;
    if byte_len == 0 || buf_ptr == 0 || byte_len > 2048 {
        return Vec::new();
    }
    let raw = if buf_ptr < in_bytes.len() && buf_ptr.saturating_add(byte_len) <= in_bytes.len() {
        in_bytes[buf_ptr..buf_ptr + byte_len].to_vec()
    } else if in_base_addr != 0
        && buf_ptr >= in_base_addr
        && (buf_ptr - in_base_addr).saturating_add(byte_len) <= in_bytes.len()
    {
        let rel = buf_ptr - in_base_addr;
        in_bytes[rel..rel + byte_len].to_vec()
    } else {
        // SAFETY: fault-protected capture from caller address space.
        match unsafe {
            capture::capture_bytes(core::ptr::with_exposed_provenance(buf_ptr), byte_len, mode)
        } {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        }
    };
    let Ok(mut out) = crate::rt::try_vec_with_capacity::<u16>(raw.len() / 2) else {
        return Vec::new();
    };
    for &ch in raw.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(ch);
        if u == 0 {
            break;
        }
        out.push(u);
    }
    out
}

/// Populate `out_bytes` (`>= WMI_LOGGER_INFO_SIZE`) from `session`.
fn fill_logger_info(session: &TraceSession, out_bytes: &mut [u8], out_base_addr: usize) -> usize {
    write_u64_le(out_bytes, 0x08, u64::from(session.logger_id));
    out_bytes[0x18..0x28].copy_from_slice(&session.guid);
    write_u32_le(out_bytes, 0x28, session.client_context);
    write_u32_le(out_bytes, 0x30, session.buffer_size_kb);
    write_u32_le(out_bytes, 0x34, session.min_buffers);
    write_u32_le(out_bytes, 0x38, session.max_buffers);
    write_u32_le(out_bytes, 0x3C, session.max_file_size);
    write_u32_le(out_bytes, 0x40, session.log_file_mode);
    write_u32_le(out_bytes, 0x44, session.flush_timer);
    write_u32_le(out_bytes, 0x48, session.enable_flags);
    write_u32_le(out_bytes, 0x4C, session.age_limit as u32);
    write_u32_le(out_bytes, 0x60, session.min_buffers);
    write_u32_le(out_bytes, 0x64, session.min_buffers);
    write_u32_le(out_bytes, 0x68, session.events_lost);
    write_u32_le(out_bytes, 0x6C, session.buffers_written);

    let mut cursor = WMI_LOGGER_INFO_SIZE;
    let write_us = |dst: &mut [u8], cur: &mut usize, us_off: usize, s: &[u16]| {
        if s.is_empty() {
            write_u16_le(dst, us_off, 0);
            return;
        }
        let byte_len = s.len() * 2;
        let need = byte_len + 2;
        let existing_ptr = read_u64_le(dst, us_off + 8) as usize;
        let existing_max = read_u16_le(dst, us_off + 2) as usize;
        let target_rel = if out_base_addr != 0
            && existing_ptr >= out_base_addr + WMI_LOGGER_INFO_SIZE
            && (existing_ptr - out_base_addr).saturating_add(need) <= dst.len()
            && (existing_max == 0 || existing_max >= need)
        {
            Some(existing_ptr - out_base_addr)
        } else if cur.saturating_add(need) <= dst.len() {
            let r = *cur;
            *cur = (*cur + need + 7) & !7;
            Some(r)
        } else {
            None
        };
        if let Some(rel) = target_rel {
            for (i, &ch) in s.iter().enumerate() {
                write_u16_le(dst, rel + i * 2, ch);
            }
            write_u16_le(dst, rel + byte_len, 0);
            write_u16_le(dst, us_off, byte_len as u16);
            write_u16_le(dst, us_off + 2, need as u16);
            write_u64_le(dst, us_off + 8, (out_base_addr + rel) as u64);
            if rel + need > *cur {
                *cur = rel + need;
            }
        }
    };
    write_us(out_bytes, &mut cursor, 0x90, &session.name_u16);
    write_us(out_bytes, &mut cursor, 0x80, &session.log_file_u16);
    let total = cursor.max(WMI_LOGGER_INFO_SIZE).min(out_bytes.len());
    write_u32_le(out_bytes, 0x00, total as u32);
    total
}

/// Verify whether the calling thread is authorized to administer ETW trace
/// sessions (`SEC-2`): `KernelMode`, `SeSystemProfilePrivilege`, `SeTcbPrivilege`,
/// `SYSTEM`, or `Administrators` membership.
fn caller_can_control_etw(mode: i8) -> bool {
    if !capture::is_user(mode) {
        return true;
    }
    if crate::se::access::SeSinglePrivilegeCheck(
        nk_ntabi::se::LUID {
            LowPart: nk_se::token::SE_SYSTEM_PROFILE_PRIVILEGE as u32,
            HighPart: 0,
        },
        mode,
    ) != 0
        || crate::se::access::SeSinglePrivilegeCheck(
            nk_ntabi::se::LUID {
                LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                HighPart: 0,
            },
            mode,
        ) != 0
    {
        return true;
    }
    // Check effective token for SYSTEM or enabled Administrators group.
    let mut subject = core::mem::MaybeUninit::<nk_ntabi::se::SECURITY_SUBJECT_CONTEXT>::zeroed();
    // SAFETY: local subject context captured for the calling thread.
    unsafe {
        crate::se::token::SeCaptureSubjectContext(subject.as_mut_ptr());
        let tok = crate::se::token::effective(subject.as_ptr());
        let is_admin = tok.user.sid.as_slice() == nk_se::token::LOCAL_SYSTEM
            || tok.groups.iter().any(|g| {
                (g.attributes & nk_se::token::SE_GROUP_ENABLED) != 0
                    && (g.sid.as_slice() == nk_se::token::ADMINISTRATORS
                        || g.sid.as_slice() == nk_se::token::LOCAL_SYSTEM)
            });
        crate::se::token::SeReleaseSubjectContext(subject.as_mut_ptr());
        is_admin
    }
}

/// Handle `NtTraceControl` operations `1..=5` (`WMI_LOGGER_INFORMATION`).
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
unsafe fn handle_logger_control(
    operation: u32,
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
    return_length: *mut u32,
    mode: i8,
) -> NTSTATUS {
    if in_buf.is_null() || (in_len as usize) < WMI_LOGGER_INFO_SIZE {
        return STATUS_INVALID_PARAMETER;
    }
    let cap_in = (in_len as usize).min(16 * 1024);
    // SAFETY: fault-protected capture from caller buffer.
    let in_bytes = match unsafe { capture::capture_bytes(in_buf.cast(), cap_in, mode) } {
        Ok(b) => b,
        Err(st) => return st,
    };
    let hist = read_u64_le(&in_bytes, 0x08);
    let req_logger_id = (hist & 0xFFFF) as u16;
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&in_bytes[0x18..0x28]);
    // SAFETY: `in_bytes` was captured from `in_buf`.
    let name_u16 = unsafe { read_logger_string(&in_bytes, in_buf.addr(), 0x90, mode) };
    let name_str = String::from_utf16_lossy(&name_u16);
    let name_lower = name_str.to_ascii_lowercase();
    // SAFETY: `in_bytes` was captured from `in_buf`.
    let log_file_u16 = unsafe { read_logger_string(&in_bytes, in_buf.addr(), 0x80, mode) };

    let mut out_bytes = if !out_buf.is_null() && (out_len as usize) >= WMI_LOGGER_INFO_SIZE {
        let cap_out = (out_len as usize).min(16 * 1024);
        let Ok(mut v) = crate::rt::try_zeroed_bytes(cap_out) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let copy_n = in_bytes.len().min(cap_out);
        v[..copy_n].copy_from_slice(&in_bytes[..copy_n]);
        Some(v)
    } else {
        None
    };

    let caller_pid = crate::ps::process::PsGetCurrentProcessId() as u64;
    let is_admin = caller_can_control_etw(mode);
    if operation == ETW_START_LOGGER && !is_admin {
        return STATUS_ACCESS_DENIED;
    }
    let mut to_signal = Vec::new();
    let mut dropped_consumers = Vec::new();
    let mut started_id: Option<u16> = None;
    let (status, ret_len) = if matches!(operation, ETW_QUERY_LOGGER | ETW_FLUSH_LOGGER) {
        let g = TRACE_STATE.read();
        if let Some(idx) = g.find_session_idx(req_logger_id, &name_lower, &guid) {
            if !is_admin && g.sessions[idx].owner_pid != caller_pid {
                (STATUS_ACCESS_DENIED, 0)
            } else {
                let n = if let Some(ref mut ob) = out_bytes {
                    fill_logger_info(&g.sessions[idx], ob, out_buf.addr())
                } else {
                    0
                };
                (STATUS_SUCCESS, n)
            }
        } else {
            (STATUS_WMI_INSTANCE_NOT_FOUND, 0)
        }
    } else {
        // Hold `DELIVERY_LOCK` before `TRACE_STATE` on `ETW_STOP_LOGGER` so
        // any in-flight `deliver_to_consumer` completes before consumer buffers
        // are torn down (`PassiveRank::EtwDelivery < PassiveRank::EtwState`, SEC-2).
        let _delivery_guard = (operation == ETW_STOP_LOGGER).then(|| DELIVERY_LOCK.lock());
        let mut g = TRACE_STATE.lock();
        match operation {
            ETW_START_LOGGER => {
                if !name_lower.is_empty() && g.sessions.iter().any(|s| s.name_lower == name_lower) {
                    (STATUS_OBJECT_NAME_COLLISION, 0)
                } else if let Some(id) = g.alloc_logger_id() {
                    if g.sessions.try_reserve(1).is_err() {
                        (STATUS_INSUFFICIENT_RESOURCES, 0)
                    } else {
                        let buf_kb = read_u32_le(&in_bytes, 0x30);
                        let min_b = read_u32_le(&in_bytes, 0x34);
                        let max_b = read_u32_le(&in_bytes, 0x38);
                        let session = TraceSession {
                            logger_id: id,
                            owner_pid: caller_pid,
                            name_u16,
                            name_lower,
                            log_file_u16,
                            guid,
                            client_context: read_u32_le(&in_bytes, 0x28),
                            buffer_size_kb: if buf_kb == 0 {
                                64
                            } else {
                                buf_kb.clamp(1, MAX_BUFFER_SIZE_KB)
                            },
                            min_buffers: if min_b == 0 { 2 } else { min_b },
                            max_buffers: if max_b == 0 { 24 } else { max_b },
                            max_file_size: read_u32_le(&in_bytes, 0x3C),
                            log_file_mode: read_u32_le(&in_bytes, 0x40),
                            flush_timer: read_u32_le(&in_bytes, 0x44),
                            enable_flags: read_u32_le(&in_bytes, 0x48),
                            age_limit: read_u32_le(&in_bytes, 0x4C) as i32,
                            buffers_written: 0,
                            events_lost: 0,
                        };
                        let n = if let Some(ref mut ob) = out_bytes {
                            fill_logger_info(&session, ob, out_buf.addr())
                        } else {
                            0
                        };
                        g.sessions.push(session);
                        started_id = Some(id);
                        (STATUS_SUCCESS, n)
                    }
                } else {
                    (STATUS_INSUFFICIENT_RESOURCES, 0)
                }
            }
            ETW_STOP_LOGGER => {
                if let Some(idx) = g.find_session_idx(req_logger_id, &name_lower, &guid) {
                    if !is_admin && g.sessions[idx].owner_pid != caller_pid {
                        (STATUS_ACCESS_DENIED, 0)
                    } else {
                        let removed = g.sessions.swap_remove(idx);
                        let n = if let Some(ref mut ob) = out_bytes {
                            fill_logger_info(&removed, ob, out_buf.addr())
                        } else {
                            0
                        };
                        let mut i = 0;
                        while i < g.consumers.len() {
                            if g.consumers[i].logger_id == removed.logger_id {
                                let c = g.consumers.swap_remove(i);
                                if let Some(ref ev) = c.disconnect_event {
                                    to_signal.push(ev.clone_obref());
                                }
                                dropped_consumers.push(c);
                            } else {
                                i += 1;
                            }
                        }
                        g.enables.retain(|e| e.logger_id != removed.logger_id);
                        if g.sessions.is_empty() {
                            g.sessions.shrink_to_fit();
                        }
                        if g.consumers.is_empty() {
                            g.consumers.shrink_to_fit();
                        }
                        if g.enables.is_empty() {
                            g.enables.shrink_to_fit();
                        }
                        (STATUS_SUCCESS, n)
                    }
                } else {
                    (STATUS_WMI_INSTANCE_NOT_FOUND, 0)
                }
            }
            ETW_UPDATE_LOGGER => {
                if let Some(idx) = g.find_session_idx(req_logger_id, &name_lower, &guid) {
                    if !is_admin && g.sessions[idx].owner_pid != caller_pid {
                        (STATUS_ACCESS_DENIED, 0)
                    } else {
                        let s = &mut g.sessions[idx];
                        let new_mode = read_u32_le(&in_bytes, 0x40);
                        if new_mode != 0 {
                            s.log_file_mode = new_mode;
                        }
                        s.flush_timer = read_u32_le(&in_bytes, 0x44);
                        s.enable_flags = read_u32_le(&in_bytes, 0x48);
                        let n = if let Some(ref mut ob) = out_bytes {
                            fill_logger_info(s, ob, out_buf.addr())
                        } else {
                            0
                        };
                        (STATUS_SUCCESS, n)
                    }
                } else {
                    (STATUS_WMI_INSTANCE_NOT_FOUND, 0)
                }
            }
            _ => (STATUS_INVALID_PARAMETER, 0),
        }
    };

    // Drop removed `RealtimeConsumer`s (and their `OwnedObRef`s) outside `TRACE_STATE`.
    drop(dropped_consumers);
    if !to_signal.is_empty() {
        signal_events(to_signal);
    }
    if status == STATUS_SUCCESS
        && let Some(ob) = out_bytes
        && !out_buf.is_null()
        && ret_len > 0
    {
        // SAFETY: fault-protected copy to caller output buffer.
        if let Err(st) = unsafe { capture::copy_to_caller(out_buf.cast(), &ob[..ret_len], mode) } {
            if let Some(id) = started_id {
                let mut g = TRACE_STATE.lock();
                g.sessions.retain(|s| s.logger_id != id);
            }
            return st;
        }
    }
    if !return_length.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe { capture::write(return_length, ret_len as u32, mode) };
    }
    status
}

/// Handle `NtTraceControl(EtwRealtimeConnectCode = 11)`.
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
unsafe fn handle_realtime_connect(
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
    return_length: *mut u32,
    mode: i8,
) -> NTSTATUS {
    if in_buf.is_null() || (in_len as usize) < REALTIME_CONNECT_SIZE {
        return STATUS_INVALID_PARAMETER;
    }
    if out_buf.is_null() || (out_len as usize) < REALTIME_CONNECT_SIZE {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: fault-protected capture of `ETW_REALTIME_CONNECT_CONTEXT`.
    let mut ctx =
        match unsafe { capture::capture_bytes(in_buf.cast(), REALTIME_CONNECT_SIZE, mode) } {
            Ok(b) => b,
            Err(st) => return st,
        };
    let logger_id = (read_u32_le(&ctx, 0x00) & 0xFFFF) as u16;
    let reserve_size = read_u32_le(&ctx, 0x04);
    let reserve_ptr = read_u64_le(&ctx, 0x08);
    let bitmap_ptr = read_u64_le(&ctx, 0x10);
    let disc_h = read_u64_le(&ctx, 0x18);
    let data_h = read_u64_le(&ctx, 0x20);
    let list_head_ptr = read_u64_le(&ctx, 0x28);
    let buf_cnt_ptr = read_u64_le(&ctx, 0x30);
    let ev_lost_ptr = read_u64_le(&ctx, 0x38);
    let buf_lost_ptr = read_u64_le(&ctx, 0x40);
    let user_limit = crate::mm::user::USER_PROBE_ADDRESS;
    let valid_user_range = |ptr: u64, len: u64, align: u64| -> bool {
        ptr != 0
            && (ptr & (align - 1)) == 0
            && ptr
                .checked_add(len)
                .is_some_and(|end| !capture::is_user(mode) || end <= user_limit)
    };
    if reserve_size < 4096
        || (reserve_size & 0xFFF) != 0
        || reserve_size > MAX_RESERVE_SIZE
        || !valid_user_range(reserve_ptr, u64::from(reserve_size), 4096)
    {
        return STATUS_INVALID_PARAMETER;
    }
    let total_pages = u64::from(reserve_size) / 4096;
    let bm_bytes = total_pages.div_ceil(32).max(1) * 4;
    if !valid_user_range(bitmap_ptr, bm_bytes, 4)
        || (list_head_ptr != 0 && !valid_user_range(list_head_ptr, 8, 8))
        || (buf_cnt_ptr != 0 && !valid_user_range(buf_cnt_ptr, 4, 4))
    {
        return STATUS_INVALID_PARAMETER;
    }
    let hmode = capture::handle_mode(mode);

    let ref_event = |h: u64| -> Result<Option<OwnedObRef>, NTSTATUS> {
        if h == 0 {
            return Ok(None);
        }
        let (obj, _) = handle::reference_for(h, Some(&raw const object::EVENT_TYPE), 0x2, hmode)?;
        Ok(Some(OwnedObRef::from_obref(obj)))
    };
    let disconnect_event = match ref_event(disc_h) {
        Ok(e) => e,
        Err(st) => return st,
    };
    let data_available_event = match ref_event(data_h) {
        Ok(e) => e,
        Err(st) => return st,
    };

    let pid = crate::ps::process::PsGetCurrentProcessId() as u64;
    let is_admin = caller_can_control_etw(mode);
    // Validate session existence, ownership, and capacity before allocating a
    // consumer object or touching the caller's output buffer.
    {
        let g = TRACE_STATE.read();
        let Some(sess) = g.sessions.iter().find(|s| s.logger_id == logger_id) else {
            drop(g);
            drop((disconnect_event, data_available_event));
            return STATUS_WMI_INSTANCE_NOT_FOUND;
        };
        if !is_admin && sess.owner_pid != pid {
            drop(g);
            drop((disconnect_event, data_available_event));
            return STATUS_ACCESS_DENIED;
        }
        if g.consumers.len() >= MAX_CONSUMERS {
            drop(g);
            drop((disconnect_event, data_available_event));
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }

    let consumer_id = NEXT_CONSUMER_ID.fetch_add(1, Ordering::Relaxed);
    let Some(body) = object::create(&object::ETW_CONSUMER_TYPE, size_of::<EtwConsumerObject>())
    else {
        drop((disconnect_event, data_available_event));
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: fresh `ETW_CONSUMER_TYPE` body allocated with `size_of::<EtwConsumerObject>()`.
    unsafe {
        body.cast::<EtwConsumerObject>()
            .write(EtwConsumerObject { consumer_id })
    };
    // SAFETY: `object::create` returned an initial owned reference to `body`.
    let obj_ref = unsafe { ObRef::adopt(body) };

    let kernel_handle = handle::is_kernel_handle_open(mode, 0);
    // SAFETY: `obj_ref` keeps `body` alive.
    let connect_handle = match unsafe {
        handle::open_with(
            obj_ref.body(),
            object::ETW_CONSUMER_TYPE.generic_all(),
            nk_ob::handles::Attributes {
                inherit: false,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => {
            drop((obj_ref, disconnect_event, data_available_event));
            return st;
        }
    };

    let sys_time = crate::ke::time::system_time();
    // SAFETY: null frequency pointer is permitted by `KeQueryPerformanceCounter`.
    let perf = unsafe { crate::ke::time::KeQueryPerformanceCounter(core::ptr::null_mut()) } as u64;
    write_u64_le(&mut ctx, 0x48, connect_handle);
    write_u64_le(&mut ctx, 0x50, sys_time);
    write_u64_le(&mut ctx, 0x58, perf);
    // Copy the connection context out to the caller BEFORE publishing the
    // consumer so no event can be delivered into its buffers before
    // `NtTraceControl` populates `RealTimeConnectHandle`. Keep `obj_ref` alive
    // until after insertion so a concurrent `NtClose(connect_handle)` cannot
    // run `delete_etw_consumer` before `consumer_id` is in `g.consumers`.
    // SAFETY: fault-protected copy of `0x60` bytes to caller output buffer.
    if let Err(st) = unsafe { capture::copy_to_caller(out_buf.cast(), &ctx, mode) } {
        let _ = handle::close_for(connect_handle, hmode);
        drop((obj_ref, disconnect_event, data_available_event));
        return st;
    }

    let proc_ptr = crate::ps::process::PsGetCurrentProcess();
    // SAFETY: current process is live; take a counted `ObRef<Process>`.
    let proc_ref = OwnedObRef::from_typed(unsafe { ObRef::new_typed(proc_ptr) });
    let insert_res = {
        let mut g = TRACE_STATE.lock();
        if let Some(sess) = g.sessions.iter().find(|s| s.logger_id == logger_id) {
            if !is_admin && sess.owner_pid != pid {
                Err((
                    STATUS_ACCESS_DENIED,
                    proc_ref,
                    disconnect_event,
                    data_available_event,
                ))
            } else if g.consumers.len() >= MAX_CONSUMERS || g.consumers.try_reserve(1).is_err() {
                Err((
                    STATUS_INSUFFICIENT_RESOURCES,
                    proc_ref,
                    disconnect_event,
                    data_available_event,
                ))
            } else {
                g.consumers.push(RealtimeConsumer {
                    consumer_id,
                    pid,
                    logger_id,
                    process: proc_ref,
                    reserve_ptr,
                    reserve_size,
                    bitmap_ptr,
                    buffer_list_head_ptr: list_head_ptr,
                    buffer_count_ptr: buf_cnt_ptr,
                    events_lost_ptr: ev_lost_ptr,
                    buffers_lost_ptr: buf_lost_ptr,
                    disconnect_event,
                    data_available_event,
                    seq: 0,
                });
                Ok(())
            }
        } else {
            Err((
                STATUS_WMI_INSTANCE_NOT_FOUND,
                proc_ref,
                disconnect_event,
                data_available_event,
            ))
        }
    };
    if let Err((st, p, d, a)) = insert_res {
        let _ = handle::close_for(connect_handle, hmode);
        drop((obj_ref, p, d, a));
        return st;
    }
    drop(obj_ref);
    if !return_length.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe { capture::write(return_length, REALTIME_CONNECT_SIZE as u32, mode) };
    }
    STATUS_SUCCESS
}

/// Handle `NtTraceControl(EtwRealtimeDisconnectConsumerByHandle = 14)`.
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
unsafe fn handle_realtime_disconnect(
    in_buf: *const c_void,
    in_len: u32,
    return_length: *mut u32,
    mode: i8,
) -> NTSTATUS {
    if in_buf.is_null() || in_len < 8 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: fault-protected read of 8-byte connect handle.
    let ch = match unsafe { capture::read(in_buf.cast::<u64>(), mode) } {
        Ok(v) => v,
        Err(st) => return st,
    };
    let (obj, _) = match handle::reference_for(
        ch,
        Some(&raw const object::ETW_CONSUMER_TYPE),
        0,
        capture::handle_mode(mode),
    ) {
        Ok(v) => v,
        Err(st) => return st,
    };
    // SAFETY: `obj` is a live `ETW_CONSUMER_TYPE` body.
    let consumer_id = unsafe { (*obj.body().cast::<EtwConsumerObject>()).consumer_id };
    drop(obj);

    let caller_pid = crate::ps::process::PsGetCurrentProcessId() as u64;
    let is_user = capture::is_user(mode);
    let (dropped, to_signal): (Vec<RealtimeConsumer>, Vec<ObRef>) = {
        // Hold `DELIVERY_LOCK` before `TRACE_STATE` (`EtwDelivery < EtwState`)
        // so any in-flight `deliver_to_consumer` completes before returning to
        // user space, preventing cross-process user-VA corruption after unmap (SEC-2).
        let _delivery_guard = DELIVERY_LOCK.lock();
        let mut g = TRACE_STATE.lock();
        let mut removed = Vec::new();
        let mut wakes = Vec::new();
        let mut i = 0;
        while i < g.consumers.len() {
            if g.consumers[i].consumer_id == consumer_id
                && (!is_user || g.consumers[i].pid == caller_pid)
            {
                let c = g.consumers.swap_remove(i);
                if let Some(ref ev) = c.disconnect_event {
                    wakes.push(ev.clone_obref());
                }
                removed.push(c);
            } else {
                i += 1;
            }
        }
        if g.consumers.is_empty() {
            g.consumers.shrink_to_fit();
        }
        (removed, wakes)
    };
    drop(dropped);
    if !to_signal.is_empty() {
        signal_events(to_signal);
    }
    if !return_length.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe { capture::write(return_length, 0u32, mode) };
    }
    STATUS_SUCCESS
}

/// Handle `NtTraceControl(op = 27)`: bind the calling process's ETW
/// notification `KEVENT` handle.
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
unsafe fn handle_register_proc_event(
    in_buf: *const c_void,
    in_len: u32,
    return_length: *mut u32,
    mode: i8,
) -> NTSTATUS {
    if in_buf.is_null() || in_len < 4 {
        return STATUS_INVALID_PARAMETER;
    }
    let ev_h = if in_len >= 8 {
        // SAFETY: fault-protected read of 8-byte event handle.
        match unsafe { capture::read(in_buf.cast::<u64>(), mode) } {
            Ok(h) => h,
            Err(st) => return st,
        }
    } else {
        // SAFETY: fault-protected read of 4-byte event handle.
        match unsafe { capture::read(in_buf.cast::<u32>(), mode) } {
            Ok(h) => u64::from(h),
            Err(st) => return st,
        }
    };
    let (ev_obj, _) = match handle::reference_for(
        ev_h,
        Some(&raw const object::EVENT_TYPE),
        0x2,
        capture::handle_mode(mode),
    ) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let pid = crate::ps::process::PsGetCurrentProcessId() as u64;
    let reg_res = {
        let mut g = TRACE_STATE.lock();
        if let Some(pe) = g.try_proc_entry_mut(pid) {
            if pe.event.is_some() {
                Err((STATUS_ALREADY_REGISTERED, ev_obj))
            } else {
                let has_pending = !pe.queue.is_empty();
                let wake = has_pending.then(|| {
                    // SAFETY: `ev_obj` is live.
                    unsafe { ObRef::new(ev_obj.body()) }
                });
                pe.event = Some(OwnedObRef::from_obref(ev_obj));
                Ok(wake)
            }
        } else {
            Err((STATUS_INSUFFICIENT_RESOURCES, ev_obj))
        }
    };
    let wake = match reg_res {
        Ok(w) => w,
        Err((st, ev)) => {
            drop(ev);
            return st;
        }
    };
    if let Some(ev) = wake {
        signal_events(alloc::vec![ev]);
    }
    if !return_length.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe { capture::write(return_length, 0u32, mode) };
    }
    STATUS_SUCCESS
}

/// Handle `NtTraceControl(op = 15)`: register a user-mode ETW provider GUID.
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
unsafe fn handle_register_um_guid(
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
    return_length: *mut u32,
    mode: i8,
) -> NTSTATUS {
    if in_buf.is_null()
        || out_buf.is_null()
        || (in_len as usize) < 24
        || (out_len as usize) < REGISTER_GUID_SIZE
    {
        return STATUS_INVALID_PARAMETER;
    }
    let copy_in = (in_len as usize).min(REGISTER_GUID_SIZE);
    // SAFETY: fault-protected capture of `ETW_REGISTER_GUID`.
    let in_bytes = match unsafe { capture::capture_bytes(in_buf.cast(), copy_in, mode) } {
        Ok(b) => b,
        Err(st) => return st,
    };
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&in_bytes[0..16]);
    let reg_index = read_u32_le(&in_bytes, 20);
    let reg_id = NEXT_REG_ID.fetch_add(1, Ordering::Relaxed);
    let pid = crate::ps::process::PsGetCurrentProcessId() as u64;

    let Some(body) = object::create(&object::ETW_REG_TYPE, size_of::<EtwRegObject>()) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: fresh `ETW_REG_TYPE` body allocated with `size_of::<EtwRegObject>()`.
    unsafe { body.cast::<EtwRegObject>().write(EtwRegObject { reg_id }) };
    // SAFETY: `object::create` returned an initial owned reference to `body`.
    let obj_ref = unsafe { ObRef::adopt(body) };

    let kernel_handle = handle::is_kernel_handle_open(mode, 0);
    // SAFETY: `obj_ref` keeps `body` alive.
    let h = match unsafe {
        handle::open_with(
            obj_ref.body(),
            object::ETW_REG_TYPE.generic_all(),
            nk_ob::handles::Attributes {
                inherit: false,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };

    let existing_enable = {
        let g = TRACE_STATE.read();
        if g.regs.len() >= MAX_REGS {
            drop(g);
            let _ = handle::close_for(h, capture::handle_mode(mode));
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        g.enables
            .iter()
            .find(|e| e.guid == guid && e.is_enabled != 0)
            .copied()
    };

    let mut out = [0u8; REGISTER_GUID_SIZE];
    out[..copy_in].copy_from_slice(&in_bytes);
    write_u64_le(&mut out, 0x18, h);
    write_u32_le(&mut out, 0x2C, REGISTER_GUID_SIZE as u32);
    if let Some(en) = existing_enable {
        write_u32_le(&mut out, 0x70, en.is_enabled);
        out[0x74] = en.level;
        write_u32_le(&mut out, 0x78, en.enable_property | 0x40);
        write_u64_le(&mut out, 0x80, en.match_any);
        write_u64_le(&mut out, 0x88, en.match_all);
        write_u16_le(&mut out, 0x90, en.logger_id);
        out[0x92] = en.level;
        write_u32_le(&mut out, 0x94, en.match_any as u32);
        write_u32_le(&mut out, 0x98, en.is_enabled);
    }

    // Copy registration output BEFORE publishing to `g.regs` or signaling the
    // process notification thread, so a fault never leaves queued packets or a
    // half-initialized registration.
    // SAFETY: fault-protected copy to caller output buffer.
    if let Err(st) = unsafe { capture::copy_to_caller(out_buf.cast(), &out, mode) } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }

    let wake_ev = {
        let mut g = TRACE_STATE.lock();
        if g.regs.len() >= MAX_REGS || g.regs.try_reserve(1).is_err() {
            drop(g);
            let _ = handle::close_for(h, capture::handle_mode(mode));
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        g.regs.push(UserRegEntry {
            reg_id,
            pid,
            guid,
            reg_index,
        });
        let matched: Vec<EnableEntry> = g
            .enables
            .iter()
            .filter(|e| e.guid == guid && e.is_enabled != 0)
            .copied()
            .collect();
        let mut queued_any = false;
        for en in &matched {
            let Ok(mut pkt) = crate::rt::try_zeroed_bytes(ENABLE_PACKET_MIN_SIZE) else {
                break;
            };
            write_u32_le(&mut pkt, 0x00, ETW_NOTIFICATION_TYPE_ENABLE);
            write_u32_le(&mut pkt, 0x04, ENABLE_PACKET_MIN_SIZE as u32);
            write_u32_le(&mut pkt, 0x08, 1);
            write_u32_le(&mut pkt, 0x14, 1);
            write_u64_le(&mut pkt, 0x18, u64::from(reg_index));
            write_u32_le(&mut pkt, 0x24, pid as u32);
            pkt[0x28..0x38].copy_from_slice(&guid);
            write_u32_le(&mut pkt, 0x48, en.is_enabled);
            pkt[0x4C] = en.level;
            write_u16_le(&mut pkt, 0x4E, 0);
            write_u32_le(&mut pkt, 0x50, en.enable_property | 0x40);
            write_u64_le(&mut pkt, 0x58, en.match_any);
            write_u64_le(&mut pkt, 0x60, en.match_all);
            write_u16_le(&mut pkt, 0x68, en.logger_id);
            pkt[0x6A] = en.level;
            write_u32_le(&mut pkt, 0x6C, en.match_any as u32);
            write_u32_le(&mut pkt, 0x70, en.is_enabled);
            if let Some(pe) = g.try_proc_entry_mut(pid)
                && pe.queue.len() < 256
            {
                pe.queue.push_back(pkt);
                queued_any = true;
            }
        }
        if queued_any {
            g.procs
                .iter()
                .find(|p| p.pid == pid)
                .and_then(|pe| pe.event.as_ref().map(OwnedObRef::clone_obref))
        } else {
            None
        }
    };

    if let Some(ev) = wake_ev {
        signal_events(alloc::vec![ev]);
    }
    if !return_length.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe { capture::write(return_length, REGISTER_GUID_SIZE as u32, mode) };
    }
    STATUS_SUCCESS
}

/// Handle `NtTraceControl(op = 16)`: dequeue the next pending ETW notification
/// for the calling process.
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
unsafe fn handle_receive_notification(
    out_buf: *mut c_void,
    out_len: u32,
    return_length: *mut u32,
    mode: i8,
) -> NTSTATUS {
    let pid = crate::ps::process::PsGetCurrentProcessId() as u64;
    enum Dequeue {
        Empty,
        TooSmall(u32),
        Packet(Vec<u8>, bool),
    }
    let res = {
        let mut g = TRACE_STATE.lock();
        if let Some(pos) = g.procs.iter().position(|p| p.pid == pid) {
            if let Some(front) = g.procs[pos].queue.front() {
                let need = front.len();
                if out_buf.is_null() || (out_len as usize) < need {
                    Dequeue::TooSmall(need as u32)
                } else {
                    let pkt = g.procs[pos].queue.pop_front().unwrap();
                    let more = !g.procs[pos].queue.is_empty();
                    if !more && g.procs[pos].event.is_none() {
                        g.procs.swap_remove(pos);
                        if g.procs.is_empty() {
                            g.procs.shrink_to_fit();
                        }
                    }
                    Dequeue::Packet(pkt, more)
                }
            } else {
                Dequeue::Empty
            }
        } else {
            Dequeue::Empty
        }
    };
    let (pkt, more) = match res {
        Dequeue::Empty => {
            if !return_length.is_null() {
                // SAFETY: per the contract; `TRACE_STATE` is not held.
                let _ = unsafe { capture::write(return_length, 0u32, mode) };
            }
            return STATUS_NO_MORE_ENTRIES;
        }
        Dequeue::TooSmall(need) => {
            if !return_length.is_null() {
                // SAFETY: per the contract; `TRACE_STATE` is not held.
                let _ = unsafe { capture::write(return_length, need, mode) };
            }
            return STATUS_BUFFER_TOO_SMALL;
        }
        Dequeue::Packet(p, m) => (p, m),
    };
    // SAFETY: fault-protected copy to caller output buffer.
    if let Err(st) = unsafe { capture::copy_to_caller(out_buf.cast(), &pkt, mode) } {
        let wake = {
            let mut g = TRACE_STATE.lock();
            if let Some(pe) = g.try_proc_entry_mut(pid) {
                pe.queue.push_front(pkt);
                pe.event.as_ref().map(OwnedObRef::clone_obref)
            } else {
                None
            }
        };
        if let Some(ev) = wake {
            signal_events(alloc::vec![ev]);
        }
        return st;
    }
    if !return_length.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe { capture::write(return_length, pkt.len() as u32, mode) };
    }
    if more {
        STATUS_MORE_ENTRIES
    } else {
        STATUS_SUCCESS
    }
}

/// Handle `NtTraceControl(op = 17)`: send an ETW notification (primarily
/// `EtwNotificationTypeEnable = 3` from `EnableTraceEx2`).
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
unsafe fn handle_send_notification(
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
    return_length: *mut u32,
    mode: i8,
) -> NTSTATUS {
    if in_buf.is_null() || (in_len as usize) < NOTIFICATION_HEADER_SIZE {
        return STATUS_INVALID_PARAMETER;
    }
    let cap_in = (in_len as usize).min(16 * 1024);
    // SAFETY: fault-protected capture of notification block.
    let in_bytes = match unsafe { capture::capture_bytes(in_buf.cast(), cap_in, mode) } {
        Ok(b) => b,
        Err(st) => return st,
    };
    let ntype = read_u32_le(&in_bytes, 0x00);
    let mut dest_guid = [0u8; 16];
    dest_guid.copy_from_slice(&in_bytes[0x28..0x38]);

    let (notify_count, wakes) =
        if ntype == ETW_NOTIFICATION_TYPE_ENABLE && in_bytes.len() >= ENABLE_PACKET_MIN_SIZE {
            let is_enabled = read_u32_le(&in_bytes, 0x48);
            let raw_level = in_bytes[0x4C];
            let logger_id = read_u16_le(&in_bytes, 0x4E);
            let enable_property = read_u32_le(&in_bytes, 0x50);
            let raw_match_any = read_u64_le(&in_bytes, 0x58);
            let match_all = read_u64_le(&in_bytes, 0x60);
            // Windows ETW convention: `Level == 0` means all levels (`0xFF`) and
            // `MatchAnyKeyword == 0` means all keywords (`u64::MAX`) when enabling.
            let level = if is_enabled != 0 && raw_level == 0 {
                0xFF
            } else {
                raw_level
            };
            let match_any = if is_enabled != 0 && raw_match_any == 0 {
                u64::MAX
            } else {
                raw_match_any
            };

            let pid_caller = crate::ps::process::PsGetCurrentProcessId() as u64;
            let is_admin = caller_can_control_etw(mode);
            let mut g = TRACE_STATE.lock();
            let Some(sess) = g.sessions.iter().find(|s| s.logger_id == logger_id) else {
                return STATUS_WMI_INSTANCE_NOT_FOUND;
            };
            // Modifying session provider enables / injecting ETW notifications
            // requires ETW control privileges or session ownership (SEC-4).
            if !is_admin && sess.owner_pid != pid_caller {
                return STATUS_ACCESS_DENIED;
            }
            if is_enabled == 0 {
                g.enables
                    .retain(|e| !(e.guid == dest_guid && e.logger_id == logger_id));
            } else if let Some(slot) = g
                .enables
                .iter_mut()
                .find(|e| e.guid == dest_guid && e.logger_id == logger_id)
            {
                slot.is_enabled = is_enabled;
                slot.level = level;
                slot.enable_property = enable_property;
                slot.match_any = match_any;
                slot.match_all = match_all;
            } else {
                if g.enables.len() >= MAX_ENABLES || g.enables.try_reserve(1).is_err() {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                g.enables.push(EnableEntry {
                    guid: dest_guid,
                    logger_id,
                    is_enabled,
                    level,
                    enable_property,
                    match_any,
                    match_all,
                });
            }

            let targets: Vec<(u64, u32)> = g
                .regs
                .iter()
                .filter(|r| r.guid == dest_guid)
                .map(|r| (r.pid, r.reg_index))
                .collect();
            let mut wake_pids = Vec::new();
            for (pid, reg_index) in &targets {
                let Ok(mut pkt) = crate::rt::try_zeroed_bytes(ENABLE_PACKET_MIN_SIZE) else {
                    break;
                };
                write_u32_le(&mut pkt, 0x00, ETW_NOTIFICATION_TYPE_ENABLE);
                write_u32_le(&mut pkt, 0x04, ENABLE_PACKET_MIN_SIZE as u32);
                write_u32_le(&mut pkt, 0x08, 1);
                write_u32_le(&mut pkt, 0x14, 1);
                write_u64_le(&mut pkt, 0x18, u64::from(*reg_index));
                write_u32_le(&mut pkt, 0x24, pid_caller as u32);
                pkt[0x28..0x38].copy_from_slice(&dest_guid);
                pkt[0x38..0x48].copy_from_slice(&in_bytes[0x38..0x48]);
                // `TRACE_ENABLE_INFO` (`0x48..0x68`) with normalized `Level` / `MatchAnyKeyword`
                // matching Windows 10 `NtTraceControl(16)` output (`0x4E = 0`, `0x50 |= 0x40`).
                write_u32_le(&mut pkt, 0x48, is_enabled);
                pkt[0x4C] = level;
                write_u16_le(&mut pkt, 0x4E, 0);
                write_u32_le(&mut pkt, 0x50, enable_property | 0x40);
                write_u64_le(&mut pkt, 0x58, match_any);
                write_u64_le(&mut pkt, 0x60, match_all);
                // `ETW_LAST_ENABLE_INFO` / user enable context (`0x68..0x78`).
                write_u16_le(&mut pkt, 0x68, logger_id);
                pkt[0x6A] = raw_level;
                write_u32_le(&mut pkt, 0x6C, raw_match_any as u32);
                write_u32_le(&mut pkt, 0x70, is_enabled);
                if let Some(pe) = g.try_proc_entry_mut(*pid)
                    && pe.queue.len() < 256
                {
                    pe.queue.push_back(pkt);
                    if !wake_pids.contains(pid) {
                        wake_pids.push(*pid);
                    }
                }
            }
            let mut wakes = Vec::new();
            for pid in wake_pids {
                if let Some(pe) = g.procs.iter().find(|p| p.pid == pid)
                    && let Some(ref ev) = pe.event
                {
                    wakes.push(ev.clone_obref());
                }
            }
            (targets.len() as u32, wakes)
        } else {
            (0u32, Vec::new())
        };

    if !wakes.is_empty() {
        signal_events(wakes);
    }

    let copy_out = if !out_buf.is_null() && (out_len as usize) >= NOTIFICATION_HEADER_SIZE {
        let mut hdr = [0u8; NOTIFICATION_HEADER_SIZE];
        hdr.copy_from_slice(&in_bytes[..NOTIFICATION_HEADER_SIZE]);
        write_u32_le(&mut hdr, 0x14, notify_count);
        // SAFETY: fault-protected copy to caller output buffer.
        if let Err(st) = unsafe { capture::copy_to_caller(out_buf.cast(), &hdr, mode) } {
            return st;
        }
        NOTIFICATION_HEADER_SIZE as u32
    } else {
        0u32
    };
    if !return_length.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe { capture::write(return_length, copy_out, mode) };
    }
    STATUS_SUCCESS
}

/// Snapshot of a real-time consumer target for lock-free delivery.
struct DeliveryTarget {
    consumer_id: u64,
    logger_id: u16,
    buf_size_bytes: u32,
    seq: u64,
    proc_ref: ObRef<crate::ps::process::Process>,
    reserve_ptr: u64,
    reserve_size: u32,
    bitmap_ptr: u64,
    list_head_ptr: u64,
    buf_cnt_ptr: u64,
    data_ev: Option<ObRef>,
}

/// Deliver one formatted event record (`EVENT_HEADER` + payload, 8-byte aligned)
/// into a consumer's `ReserveBufferSpace` and signal `DataAvailableEvent` when
/// transitioning `BufferListHead` from empty (`0`) to non-empty.
fn deliver_to_consumer(t: &DeliveryTarget, event_record: &[u8], qpc: i64) {
    let delivery_guard = DELIVERY_LOCK.lock();
    // Re-verify the consumer is still connected while holding `DELIVERY_LOCK`
    // (`EtwDelivery < EtwState`): if `handle_realtime_disconnect`, `NtClose`, or
    // `ETW_STOP_LOGGER` already removed it, do not touch its user VAs (SEC-2).
    if !TRACE_STATE
        .read()
        .consumers
        .iter()
        .any(|c| c.consumer_id == t.consumer_id)
    {
        return;
    }
    let filled = WMI_BUFFER_HEADER_SIZE + event_record.len();
    let n_pages = filled.div_ceil(4096);
    let total_pages = (t.reserve_size as usize) / 4096;
    if n_pages == 0 || n_pages > total_pages || total_pages == 0 {
        return;
    }
    let bm_bytes_len = total_pages.div_ceil(32).max(1) * 4;
    let Ok(mut bm) = crate::rt::try_zeroed_bytes(bm_bytes_len) else {
        return;
    };
    // SAFETY: `t.proc_ref` holds a live `PROCESS_TYPE` reference.
    if unsafe { crate::mm::vm::read_process_bytes(t.proc_ref.as_ptr(), t.bitmap_ptr, &mut bm) }
        .is_err()
    {
        return;
    }
    // Find `n_pages` contiguous free bits in `bm`.
    let mut start_page = None;
    let mut run = 0usize;
    for p in 0..total_pages {
        let used = (bm[p / 8] & (1u8 << (p % 8))) != 0;
        if !used {
            run += 1;
            if run == n_pages {
                start_page = Some(p + 1 - n_pages);
                break;
            }
        } else {
            run = 0;
        }
    }
    let Some(p0) = start_page else {
        return;
    };
    let Some(slot_va) = t.reserve_ptr.checked_add((p0 as u64).saturating_mul(4096)) else {
        return;
    };
    let Some(entry_va) = slot_va.checked_add(0x20) else {
        return;
    };
    let slot_len = (n_pages as u64) * 4096;
    // SAFETY: `t.proc_ref` is live; commit reserved slot pages as `PAGE_READWRITE`.
    if unsafe { crate::mm::vm::commit_process_range(t.proc_ref.as_ptr(), slot_va, slot_len) }
        .is_err()
    {
        return;
    }

    let Ok(mut buf) = crate::rt::try_zeroed_bytes(filled) else {
        return;
    };
    write_u32_le(&mut buf, 0x00, t.buf_size_bytes);
    write_u32_le(&mut buf, 0x04, filled as u32);
    write_u32_le(&mut buf, 0x08, (filled as u32) | 0x0001_0000);
    write_u64_le(&mut buf, 0x10, qpc as u64);
    write_u64_le(&mut buf, 0x18, t.seq);
    // `ClientContext` (`_ETW_BUFFER_CONTEXT`): ProcessorIndex=0, LoggerId at +2.
    write_u16_le(&mut buf, 0x28, 0);
    write_u16_le(&mut buf, 0x2A, t.logger_id);
    write_u32_le(&mut buf, 0x2C, 3); // EtwBufferStateFlush
    write_u32_le(&mut buf, 0x30, filled as u32);
    write_u16_le(&mut buf, 0x34, 0x0021); // ETW_BUFFER_FLAG_FLUSH_MARKER | NORMAL
    write_u16_le(&mut buf, 0x36, 0); // ETW_BUFFER_TYPE_GENERIC
    buf[WMI_BUFFER_HEADER_SIZE..].copy_from_slice(event_record);

    // Claim only the allocated bits atomically per 32-bit word so concurrent
    // user-mode consumer bit-clears in the same or adjacent words are never lost.
    let first_word = p0 / 32;
    let last_word = (p0 + n_pages - 1) / 32;
    let rollback_bitmap = |up_to_word_exclusive: usize| {
        for w in first_word..up_to_word_exclusive {
            let mut mask = 0u32;
            let lo = (w * 32).max(p0);
            let hi = ((w + 1) * 32).min(p0 + n_pages);
            for p in lo..hi {
                mask |= 1u32 << (p - w * 32);
            }
            if let Some(word_va) = t.bitmap_ptr.checked_add((w as u64) * 4) {
                // SAFETY: `t.proc_ref` is live and `word_va` was validated 4-byte aligned.
                let _ =
                    unsafe { crate::mm::vm::atomic_and_u32(t.proc_ref.as_ptr(), word_va, !mask) };
            }
        }
    };
    for w in first_word..=last_word {
        let mut mask = 0u32;
        let lo = (w * 32).max(p0);
        let hi = ((w + 1) * 32).min(p0 + n_pages);
        for p in lo..hi {
            mask |= 1u32 << (p - w * 32);
        }
        let Some(word_va) = t.bitmap_ptr.checked_add((w as u64) * 4) else {
            rollback_bitmap(w);
            return;
        };
        // SAFETY: `t.proc_ref` is live and `word_va` was validated 4-byte aligned.
        if unsafe { crate::mm::vm::atomic_or_u32(t.proc_ref.as_ptr(), word_va, mask) }.is_err() {
            rollback_bitmap(w);
            return;
        }
    }

    // SAFETY: `t.proc_ref` is live; write buffer, push onto slist, and increment count.
    let should_signal = unsafe {
        if crate::mm::vm::write_process_bytes(t.proc_ref.as_ptr(), slot_va, &buf).is_err() {
            rollback_bitmap(last_word + 1);
            return;
        }
        let sig = if t.list_head_ptr != 0 {
            match crate::mm::vm::atomic_push_slist_u64(
                t.proc_ref.as_ptr(),
                t.list_head_ptr,
                entry_va,
            ) {
                // Match Windows `EtwpRealtimeInjectEtwBuffer`: signal the
                // auto-reset `DataAvailableEvent` ONLY when the consumer's
                // `BufferListHead` transitions from `0` (idle) to non-zero.
                // Signaling while `old != 0` (busy sentinel `0x1` or queued
                // list) leaves `DataAvailableEvent` spuriously signaled after
                // `sechost.dll` drains the list back to `0`, causing it to
                // wake on an empty head and tear down the trace session.
                Ok(old) => old == 0,
                Err(_) => {
                    rollback_bitmap(last_word + 1);
                    return;
                }
            }
        } else {
            true
        };
        if t.buf_cnt_ptr != 0 {
            let _ = crate::mm::vm::atomic_inc_u32(t.proc_ref.as_ptr(), t.buf_cnt_ptr);
        }
        sig
    };
    drop(delivery_guard);
    if should_signal && let Some(ref ev) = t.data_ev {
        // SAFETY: `ev` is a live `EVENT_TYPE`.
        unsafe { wait::KeSetEvent(ev.body().cast::<KEVENT>(), 0, 0) };
    }
}

/// Reclaim any ETW consumers, provider registrations, and notification state
/// owned by an exiting process without allocating on the teardown path (`ARCH-3`).
pub fn on_process_exit(pid: u64) {
    {
        let _delivery_guard = DELIVERY_LOCK.lock();
        let mut g = TRACE_STATE.lock();
        g.regs.retain(|r| r.pid != pid);
    }
    loop {
        let rem_c = {
            let _delivery_guard = DELIVERY_LOCK.lock();
            let mut g = TRACE_STATE.lock();
            g.consumers
                .iter()
                .position(|c| c.pid == pid)
                .map(|idx| g.consumers.swap_remove(idx))
        };
        match rem_c {
            Some(c) => drop(c),
            None => break,
        }
    }
    loop {
        let rem_p = {
            let _delivery_guard = DELIVERY_LOCK.lock();
            let mut g = TRACE_STATE.lock();
            g.procs
                .iter()
                .position(|p| p.pid == pid)
                .map(|idx| g.procs.swap_remove(idx))
        };
        match rem_p {
            Some(p) => drop(p),
            None => break,
        }
    }
}

/// `NtTraceControl`: user-mode ETW session management, real-time consumer
/// connection, and provider registration/notification control.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtTraceControl(
    operation: u32,
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    match operation {
        ETW_START_LOGGER | ETW_STOP_LOGGER | ETW_QUERY_LOGGER | ETW_UPDATE_LOGGER
        | ETW_FLUSH_LOGGER => {
            // SAFETY: per the contract.
            return unsafe {
                handle_logger_control(
                    operation,
                    in_buf,
                    in_len,
                    out_buf,
                    out_len,
                    return_length,
                    mode,
                )
            };
        }
        ETW_REALTIME_CONNECT => {
            // SAFETY: per the contract.
            return unsafe {
                handle_realtime_connect(in_buf, in_len, out_buf, out_len, return_length, mode)
            };
        }
        ETW_REALTIME_DISCONNECT_BY_HANDLE => {
            // SAFETY: per the contract.
            return unsafe { handle_realtime_disconnect(in_buf, in_len, return_length, mode) };
        }
        ETW_REGISTER_UM_GUID => {
            // SAFETY: per the contract.
            return unsafe {
                handle_register_um_guid(in_buf, in_len, out_buf, out_len, return_length, mode)
            };
        }
        ETW_RECEIVE_NOTIFICATION => {
            // SAFETY: per the contract.
            return unsafe { handle_receive_notification(out_buf, out_len, return_length, mode) };
        }
        ETW_SEND_NOTIFICATION => {
            if !caller_can_control_etw(mode) {
                return STATUS_ACCESS_DENIED;
            }
            // SAFETY: per the contract.
            return unsafe {
                handle_send_notification(in_buf, in_len, out_buf, out_len, return_length, mode)
            };
        }
        ETW_REGISTER_PROC_EVENT => {
            // SAFETY: per the contract.
            return unsafe { handle_register_proc_event(in_buf, in_len, return_length, mode) };
        }
        ETW_GET_MAX_LOGGERS => {
            if out_buf.is_null() || out_len < 4 {
                if !return_length.is_null() {
                    // SAFETY: per the contract.
                    let _ = unsafe { capture::write(return_length, 4u32, mode) };
                }
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: per the contract.
            let write_res =
                unsafe { capture::write(out_buf.cast::<u32>(), MAX_SESSIONS as u32, mode) };
            if let Err(st) = write_res {
                return st;
            }
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, 4u32, mode) };
            }
            return STATUS_SUCCESS;
        }
        _ => {}
    }
    if !return_length.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe { capture::write(return_length, 0u32, mode) };
    }
    STATUS_SUCCESS
}

/// `NtTraceEvent`: emit a user-mode ETW event and deliver it to any real-time
/// consumer attached to a session that has enabled the provider.
pub extern "C" fn NtTraceEvent(
    trace_handle: *mut c_void,
    flags: u32,
    field_size: u32,
    fields: *const c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    if fields.is_null() || field_size == 0 || field_size > 65536 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: fault-protected capture of event fields.
    let raw = match unsafe { capture::capture_bytes(fields.cast(), field_size as usize, mode) } {
        Ok(b) => b,
        Err(st) => return st,
    };

    // Resolve provider GUID from `ETW_REG_TYPE` handle (fallback to header at +0x18).
    let mut guid_from_reg = None;
    if !trace_handle.is_null()
        && let Ok((obj, _)) = handle::reference_for(
            trace_handle.addr() as u64,
            Some(&raw const object::ETW_REG_TYPE),
            0,
            capture::handle_mode(mode),
        )
    {
        // SAFETY: `obj` is a live `ETW_REG_TYPE`.
        let reg_id = unsafe { (*obj.body().cast::<EtwRegObject>()).reg_id };
        let g = TRACE_STATE.read();
        if let Some(r) = g.regs.iter().find(|r| r.reg_id == reg_id) {
            guid_from_reg = Some(r.guid);
        }
    }

    // `ETW_NT_FLAGS_TRACE_EVENT` (`0x300`): `fields` is a 120-byte (`0x78`) block
    // containing `EVENT_DESCRIPTOR` at `+0x28..+0x38`, `ActivityId` at `+0x40..+0x50`,
    // `UserDataCount` (`u32`) at `+0x54`, and `UserData` (`*const EVENT_DATA_DESCRIPTOR`)
    // at `+0x58`. Gather the user data descriptors and pack into `EVENT_HEADER` (80 bytes)
    // followed by the concatenated user payload.
    let (provider_guid, event_record) = if (flags & 0x300) == 0x300 && raw.len() >= 0x60 {
        let Some(guid) = guid_from_reg else {
            return STATUS_SUCCESS;
        };
        let ud_count = read_u32_le(&raw, 0x54) as usize;
        let ud_ptr = read_u64_le(&raw, 0x58) as usize;
        let mut payload = Vec::new();
        if ud_count > 0 && ud_count <= 128 && ud_ptr != 0 {
            // SAFETY: fault-protected capture of `EVENT_DATA_DESCRIPTOR` array (16 bytes each).
            if let Ok(descs) = unsafe {
                capture::capture_bytes(
                    core::ptr::with_exposed_provenance(ud_ptr),
                    ud_count * 16,
                    mode,
                )
            } {
                for i in 0..ud_count {
                    let off = i * 16;
                    let d_ptr = read_u64_le(&descs, off) as usize;
                    let d_sz = read_u32_le(&descs, off + 8) as usize;
                    let d_type = descs[off + 12];
                    if d_type == 0
                        && d_ptr != 0
                        && d_sz > 0
                        && payload.len().saturating_add(d_sz) <= 32768
                    {
                        // SAFETY: fault-protected capture of user data chunk.
                        if let Ok(chunk) = unsafe {
                            capture::capture_bytes(
                                core::ptr::with_exposed_provenance(d_ptr),
                                d_sz,
                                mode,
                            )
                        } {
                            payload.extend_from_slice(&chunk);
                        }
                    }
                }
            }
        }
        let unaligned = EVENT_HEADER_SIZE + payload.len();
        let aligned = (unaligned + 7) & !7;
        let Ok(mut rec) = crate::rt::try_zeroed_bytes(aligned) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        write_u16_le(&mut rec, 0x00, unaligned as u16);
        rec[0x02] = 0x13;
        rec[0x03] = 0xC0;
        let tid = crate::ps::process::PsGetCurrentThreadId() as u32;
        let pid = crate::ps::process::PsGetCurrentProcessId() as u32;
        // SAFETY: null frequency pointer is permitted.
        let qpc = unsafe { crate::ke::time::KeQueryPerformanceCounter(core::ptr::null_mut()) };
        write_u32_le(&mut rec, 0x08, tid);
        write_u32_le(&mut rec, 0x0C, pid);
        write_u64_le(&mut rec, 0x10, qpc as u64);
        rec[0x18..0x28].copy_from_slice(&guid);
        rec[0x28..0x38].copy_from_slice(&raw[0x28..0x38]);
        rec[0x40..0x50].copy_from_slice(&raw[0x40..0x50]);
        rec[EVENT_HEADER_SIZE..EVENT_HEADER_SIZE + payload.len()].copy_from_slice(&payload);
        (guid, rec)
    } else {
        return STATUS_SUCCESS;
    };

    // SAFETY: null frequency pointer is permitted.
    let qpc = unsafe { crate::ke::time::KeQueryPerformanceCounter(core::ptr::null_mut()) };
    let targets: Vec<DeliveryTarget> = {
        let mut g = TRACE_STATE.lock();
        let enabled_loggers: Vec<u16> = g
            .enables
            .iter()
            .filter(|e| e.guid == provider_guid && e.is_enabled != 0)
            .map(|e| e.logger_id)
            .collect();
        if enabled_loggers.is_empty() {
            return STATUS_SUCCESS;
        }
        let mut out = Vec::new();
        for lid in enabled_loggers {
            let buf_sz = g
                .sessions
                .iter()
                .find(|s| s.logger_id == lid)
                .map_or(64 * 1024, |s| s.buffer_size_kb.saturating_mul(1024));
            for c in &mut g.consumers {
                if c.logger_id == lid {
                    c.seq = c.seq.wrapping_add(1);
                    out.push(DeliveryTarget {
                        consumer_id: c.consumer_id,
                        logger_id: lid,
                        buf_size_bytes: buf_sz,
                        seq: c.seq,
                        proc_ref: c.process.clone_typed(),
                        reserve_ptr: c.reserve_ptr,
                        reserve_size: c.reserve_size,
                        bitmap_ptr: c.bitmap_ptr,
                        list_head_ptr: c.buffer_list_head_ptr,
                        buf_cnt_ptr: c.buffer_count_ptr,
                        data_ev: c.data_available_event.as_ref().map(OwnedObRef::clone_obref),
                    });
                }
            }
            if let Some(s) = g.sessions.iter_mut().find(|s| s.logger_id == lid) {
                s.buffers_written = s.buffers_written.wrapping_add(1);
            }
        }
        out
    };

    for t in &targets {
        deliver_to_consumer(t, &event_record, qpc);
    }
    STATUS_SUCCESS
}
