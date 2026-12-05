//! User-mode ETW trace sessions, provider registrations, enablement
//! notifications, and real-time event delivery (`NtTraceControl`, `NtTraceEvent`).

#![allow(non_snake_case)]

use crate::ex::pushlock::PushLock;
use crate::ke::wait;
use crate::ob::handle;
use crate::ob::object::{self, ObRef, TypeProcedures};
use crate::svc::capture::{Requestor, UserInBuf, UserOut, UserOutBuf, UserVa};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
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

// SAFETY: `ETW_REG_TYPE` bodies are `EtwRegObject` initialized before publication.
unsafe impl object::TypedBody for EtwRegObject {
    const TYPE: &'static object::ObjectType = &object::ETW_REG_TYPE;
}

// SAFETY: `EtwRegObject` contains a single immutable `u64` written once at creation.
unsafe impl object::SafeBody for EtwRegObject {}

/// Body of an `ETW_CONSUMER_TYPE` kernel object backing `RealTimeConnectHandle`.
struct EtwConsumerObject {
    consumer_id: u64,
    owner_pid: u64,
    /// Shared per-consumer delivery gate (`false` = connected, `true` =
    /// disconnected). Stored on both the OB object and `RealtimeConsumer` so
    /// `handle_realtime_disconnect` and `delete_etw_consumer` always wait out
    /// any in-flight `deliver_to_consumer` even if another path already
    /// removed the consumer from `TRACE_STATE.consumers`.
    delivery: Arc<PushLock<bool>>,
}

// SAFETY: `ETW_CONSUMER_TYPE` bodies are `EtwConsumerObject` initialized before publication.
unsafe impl object::TypedBody for EtwConsumerObject {
    const TYPE: &'static object::ObjectType = &object::ETW_CONSUMER_TYPE;
}

// SAFETY: `EtwConsumerObject` holds an immutable `u64` and a `Sync`
// `Arc<PushLock<bool>>` initialized once before publication and dropped in
// `delete_etw_consumer` only after the last reference is gone.
unsafe impl object::SafeBody for EtwConsumerObject {}

#[allow(dead_code)]
struct RealtimeConsumer {
    consumer_id: u64,
    pid: u64,
    logger_id: u16,
    process: ObRef<crate::ps::process::Process>,
    /// Per-consumer delivery gate (`false` = connected, `true` = disconnected).
    /// Held only during buffer delivery to *this* consumer so a stalling user
    /// fault in one consumer never blocks unrelated deliveries or disconnects.
    delivery: Arc<PushLock<bool>>,
    reserve_ptr: u64,
    reserve_size: u32,
    bitmap_ptr: u64,
    buffer_list_head_ptr: u64,
    buffer_count_ptr: u64,
    events_lost_ptr: u64,
    buffers_lost_ptr: u64,
    disconnect_event: Option<ObRef<KEVENT>>,
    data_available_event: Option<ObRef<KEVENT>>,
    seq: u64,
}

impl RealtimeConsumer {
    /// Mark this consumer disconnected and wait for any in-flight
    /// [`deliver_to_consumer`] targeting it to complete. Must be called
    /// outside `TRACE_STATE` after removing the consumer from `g.consumers`.
    fn drain_and_disconnect(&self) {
        let mut disconnected = self.delivery.lock();
        *disconnected = true;
    }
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
    event: Option<ObRef<KEVENT>>,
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
        let max = u16::try_from(MAX_SESSIONS).unwrap_or(u16::MAX);
        (1..max).find(|&id| !self.sessions.iter().any(|s| s.logger_id == id))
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
    // SAFETY: `obj` is a live `ETW_CONSUMER_TYPE` body whose last reference
    // just dropped; move its fields out so `delivery` (`Arc<PushLock<bool>>`)
    // is dropped cleanly after draining completes.
    let EtwConsumerObject {
        consumer_id,
        owner_pid: _,
        delivery,
    } = unsafe { obj.cast::<EtwConsumerObject>().read() };
    let (removed, wake) = {
        let mut g = TRACE_STATE.lock();
        if let Some(pos) = g
            .consumers
            .iter()
            .position(|c| c.consumer_id == consumer_id)
        {
            let c = g.consumers.swap_remove(pos);
            let ev = c.disconnect_event.as_ref().map(ObRef::clone_ref);
            if g.consumers.is_empty() {
                g.consumers.shrink_to_fit();
            }
            (Some(c), ev)
        } else {
            (None, None)
        }
    };
    if let Some(c) = removed {
        c.drain_and_disconnect();
        drop(c);
    } else {
        let mut disconnected = delivery.lock();
        *disconnected = true;
    }
    drop(delivery);
    if let Some(ev) = wake {
        signal_events(alloc::vec![ev]);
    }
}

/// Register `ETW_REG_TYPE` and `ETW_CONSUMER_TYPE` object procedures during boot.
pub fn init() {
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::Kind::<EtwRegObject>::new().register(TypeProcedures {
            delete: Some(delete_etw_reg),
            ..TypeProcedures::default()
        });
        object::Kind::<EtwConsumerObject>::new().register(TypeProcedures {
            delete: Some(delete_etw_consumer),
            ..TypeProcedures::default()
        });
    }
}

fn signal_events(events: Vec<ObRef<KEVENT>>) {
    for ev in events {
        // SAFETY: `ev` is a live referenced `EVENT_TYPE` whose body starts with `KEVENT`.
        unsafe { wait::KeSetEvent(ev.as_ptr(), 0, 0) };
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
fn read_logger_string<'s>(
    rq: &'s Requestor<'s>,
    in_bytes: &[u8],
    in_base_addr: usize,
    us_off: usize,
) -> Vec<u16> {
    if in_bytes.len() < us_off + 16 {
        return Vec::new();
    }
    let byte_len = (read_u16_le(in_bytes, us_off) as usize) & !1;
    let Ok(buf_ptr) = usize::try_from(read_u64_le(in_bytes, us_off + 8)) else {
        return Vec::new();
    };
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
        // SAFETY: `byte_len` and `buf_ptr` come from the single captured
        // `in_bytes` snapshot at `us_off`; `UserMode` reads are probed (`SVC-4`).
        match unsafe { rq.nested_in_buf(core::ptr::with_exposed_provenance(buf_ptr), byte_len) }
            .capture_bytes(byte_len)
        {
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
        let existing_ptr = usize::try_from(read_u64_le(dst, us_off + 8)).unwrap_or(0);
        let existing_max = read_u16_le(dst, us_off + 2) as usize;
        let base_after_hdr = (out_base_addr != 0)
            .then(|| out_base_addr.checked_add(WMI_LOGGER_INFO_SIZE))
            .flatten();
        let target_rel = if let Some(min_ptr) = base_after_hdr
            && existing_ptr >= min_ptr
            && (existing_ptr - out_base_addr).saturating_add(need) <= dst.len()
            && (existing_max == 0 || existing_max >= need)
        {
            Some(existing_ptr - out_base_addr)
        } else if cur.saturating_add(need) <= dst.len() {
            let r = *cur;
            *cur = r.saturating_add(need).saturating_add(7) & !7;
            Some(r)
        } else {
            None
        };
        if let Some(rel) = target_rel {
            for (i, &ch) in s.iter().enumerate() {
                write_u16_le(dst, rel + i * 2, ch);
            }
            write_u16_le(dst, rel + byte_len, 0);
            write_u16_le(dst, us_off, u16::try_from(byte_len).unwrap_or(u16::MAX));
            write_u16_le(dst, us_off + 2, u16::try_from(need).unwrap_or(u16::MAX));
            write_u64_le(dst, us_off + 8, out_base_addr.wrapping_add(rel) as u64);
            if rel.saturating_add(need) > *cur {
                *cur = rel.saturating_add(need);
            }
        }
    };
    write_us(out_bytes, &mut cursor, 0x90, &session.name_u16);
    write_us(out_bytes, &mut cursor, 0x80, &session.log_file_u16);
    let total = cursor.max(WMI_LOGGER_INFO_SIZE).min(out_bytes.len());
    write_u32_le(out_bytes, 0x00, u32::try_from(total).unwrap_or(u32::MAX));
    total
}

/// Verify whether the calling thread is authorized to administer ETW trace
/// sessions (`SEC-2`): `KernelMode`, `SeSystemProfilePrivilege`, `SeTcbPrivilege`,
/// `SYSTEM`, or `Administrators` membership.
fn caller_can_control_etw(rq: &Requestor<'_>) -> bool {
    if !rq.is_user() {
        return true;
    }
    let mode = rq.raw_mode();
    if crate::se::access::SeSinglePrivilegeCheck(
        nk_ntabi::se::LUID {
            LowPart: u32::try_from(nk_se::token::SE_SYSTEM_PROFILE_PRIVILEGE).unwrap_or(u32::MAX),
            HighPart: 0,
        },
        mode,
    ) != 0
        || crate::se::access::SeSinglePrivilegeCheck(
            nk_ntabi::se::LUID {
                LowPart: u32::try_from(nk_se::token::SE_TCB_PRIVILEGE).unwrap_or(u32::MAX),
                HighPart: 0,
            },
            mode,
        ) != 0
    {
        return true;
    }
    // Check effective token for SYSTEM or enabled Administrators group.
    crate::se::token::snapshot_current_effective().is_some_and(|tok| {
        tok.user.sid.as_slice() == nk_se::token::LOCAL_SYSTEM
            || tok.groups.iter().any(|g| {
                (g.attributes & nk_se::token::SE_GROUP_ENABLED) != 0
                    && (g.sid.as_slice() == nk_se::token::ADMINISTRATORS
                        || g.sid.as_slice() == nk_se::token::LOCAL_SYSTEM)
            })
    })
}

/// Handle `NtTraceControl` operations `1..=5` (`WMI_LOGGER_INFORMATION`).
fn handle_logger_control<'s>(
    rq: &'s Requestor<'s>,
    operation: u32,
    in_buf: UserInBuf<'s>,
    in_len: u32,
    mut out_buf: UserOutBuf<'s>,
    out_len: u32,
    return_length: UserOut<'s, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    if in_buf.is_null() || (in_len as usize) < WMI_LOGGER_INFO_SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let in_base_addr = in_buf.addr();
    let cap_in = (in_len as usize).min(16 * 1024);
    let in_bytes = in_buf.capture_bytes(cap_in)?;
    let hist = read_u64_le(&in_bytes, 0x08);
    let req_logger_id = (hist & 0xFFFF) as u16;
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&in_bytes[0x18..0x28]);
    let name_u16 = read_logger_string(rq, &in_bytes, in_base_addr, 0x90);
    let name_str = String::from_utf16_lossy(&name_u16);
    let name_lower = name_str.to_ascii_lowercase();
    let log_file_u16 = read_logger_string(rq, &in_bytes, in_base_addr, 0x80);

    let mut out_bytes = if !out_buf.is_null() && (out_len as usize) >= WMI_LOGGER_INFO_SIZE {
        let cap_out = (out_len as usize).min(16 * 1024);
        let mut v = crate::rt::try_zeroed_bytes(cap_out)?;
        let copy_n = in_bytes.len().min(cap_out);
        v[..copy_n].copy_from_slice(&in_bytes[..copy_n]);
        Some(v)
    } else {
        None
    };

    let caller_pid = crate::ps::process::PsGetCurrentProcessId() as u64;
    let is_admin = caller_can_control_etw(rq);
    if operation == ETW_START_LOGGER && !is_admin {
        return Err(STATUS_ACCESS_DENIED);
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
                                    to_signal.push(ev.clone_ref());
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

    // Wait for any in-flight delivery targeting each stopped consumer outside
    // `TRACE_STATE` before dropping its references or signaling disconnect.
    for c in &dropped_consumers {
        c.drain_and_disconnect();
    }
    drop(dropped_consumers);
    if !to_signal.is_empty() {
        signal_events(to_signal);
    }
    if status == STATUS_SUCCESS
        && let Some(ob) = out_bytes
        && !out_buf.is_null()
        && ret_len > 0
        && let Err(st) = out_buf.copy_from_slice(&ob[..ret_len])
    {
        if let Some(id) = started_id {
            let mut g = TRACE_STATE.lock();
            g.sessions.retain(|s| s.logger_id != id);
        }
        return Err(st);
    }
    let _ = return_length.write_opt(u32::try_from(ret_len).unwrap_or(u32::MAX));
    Ok(status)
}

/// Handle `NtTraceControl(EtwRealtimeConnectCode = 11)`.
fn handle_realtime_connect(
    rq: &Requestor<'_>,
    in_buf: UserInBuf<'_>,
    in_len: u32,
    mut out_buf: UserOutBuf<'_>,
    out_len: u32,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    if in_buf.is_null() || (in_len as usize) < REALTIME_CONNECT_SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if out_buf.is_null() || (out_len as usize) < REALTIME_CONNECT_SIZE {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    let mut ctx = in_buf.capture_bytes(REALTIME_CONNECT_SIZE)?;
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
    let is_user = rq.is_user();
    let valid_user_range = |ptr: u64, len: u64, align: u64| -> bool {
        ptr != 0
            && (ptr & (align - 1)) == 0
            && ptr
                .checked_add(len)
                .is_some_and(|end| !is_user || end <= user_limit)
    };
    if reserve_size < 4096
        || (reserve_size & 0xFFF) != 0
        || reserve_size > MAX_RESERVE_SIZE
        || !valid_user_range(reserve_ptr, u64::from(reserve_size), 4096)
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let total_pages = u64::from(reserve_size) / 4096;
    let bm_bytes = total_pages.div_ceil(32).max(1) * 4;
    if !valid_user_range(bitmap_ptr, bm_bytes, 4)
        || (list_head_ptr != 0 && !valid_user_range(list_head_ptr, 8, 8))
        || (buf_cnt_ptr != 0 && !valid_user_range(buf_cnt_ptr, 4, 4))
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let hmode = rq.handle_mode();

    let ref_event = |h: u64| -> Result<Option<ObRef<KEVENT>>, NTSTATUS> {
        if h == 0 {
            return Ok(None);
        }
        let (obj, _) =
            handle::reference_typed::<KEVENT>(nk_ntabi::ob::Handle::from_u64(h), 0x2, hmode)?;
        Ok(Some(obj))
    };
    let disconnect_event = ref_event(disc_h)?;
    let data_available_event = ref_event(data_h)?;

    let pid = crate::ps::process::PsGetCurrentProcessId() as u64;
    let is_admin = caller_can_control_etw(rq);
    // Validate session existence, ownership, and capacity before allocating a
    // consumer object or touching the caller's output buffer.
    {
        let g = TRACE_STATE.read();
        let Some(sess) = g.sessions.iter().find(|s| s.logger_id == logger_id) else {
            drop(g);
            drop((disconnect_event, data_available_event));
            return Err(STATUS_WMI_INSTANCE_NOT_FOUND);
        };
        if !is_admin && sess.owner_pid != pid {
            drop(g);
            drop((disconnect_event, data_available_event));
            return Err(STATUS_ACCESS_DENIED);
        }
        if g.consumers.len() >= MAX_CONSUMERS {
            drop(g);
            drop((disconnect_event, data_available_event));
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
    }

    let consumer_id = NEXT_CONSUMER_ID.fetch_add(1, Ordering::Relaxed);
    let delivery = Arc::new(PushLock::ranked(
        crate::ex::pushlock::PassiveRank::EtwDelivery,
        false,
    ));
    let Some(obj_ref) = object::create_typed(EtwConsumerObject {
        consumer_id,
        owner_pid: pid,
        delivery: Arc::clone(&delivery),
    }) else {
        drop((disconnect_event, data_available_event));
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };

    let kernel_handle = handle::is_kernel_handle_open(rq.raw_mode(), 0);
    let connect_handle = match handle::open_typed(
        &obj_ref,
        object::ETW_CONSUMER_TYPE.generic_all(),
        nk_ob::handles::Attributes {
            inherit: false,
            protect_from_close: false,
        },
        kernel_handle,
    ) {
        Ok(h) => h.as_u64(),
        Err(st) => {
            drop((obj_ref, disconnect_event, data_available_event));
            return Err(st);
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
    if let Err(st) = out_buf.copy_from_slice(&ctx) {
        let _ = handle::close_for(connect_handle, hmode);
        drop((obj_ref, disconnect_event, data_available_event));
        return Err(st);
    }

    let proc_ptr = crate::ps::process::PsGetCurrentProcess();
    // SAFETY: current process is live; take a counted `ObRef<Process>`.
    let proc_ref = unsafe { ObRef::new_typed(proc_ptr) };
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
                    delivery,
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
        return Err(st);
    }
    drop(obj_ref);
    let _ = return_length.write_opt(u32::try_from(REALTIME_CONNECT_SIZE).unwrap_or(u32::MAX));
    Ok(STATUS_SUCCESS)
}

/// Handle `NtTraceControl(EtwRealtimeDisconnectConsumerByHandle = 14)`.
fn handle_realtime_disconnect(
    rq: &Requestor<'_>,
    in_buf: UserInBuf<'_>,
    in_len: u32,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    if in_buf.is_null() || in_len < 8 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let ch = in_buf.read::<u64>()?;
    let (obj, _) = handle::reference_typed::<EtwConsumerObject>(
        nk_ntabi::ob::Handle::from_u64(ch),
        0,
        rq.handle_mode(),
    )?;
    let consumer_id = obj.consumer_id;
    let owner_pid = obj.owner_pid;
    let delivery = Arc::clone(&obj.delivery);
    drop(obj);

    let caller_pid = crate::ps::process::PsGetCurrentProcessId() as u64;
    let is_user = rq.is_user();
    let authorized = !is_user || owner_pid == caller_pid;
    let (dropped, to_signal): (Vec<RealtimeConsumer>, Vec<ObRef<KEVENT>>) = {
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
                    wakes.push(ev.clone_ref());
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
    // Drain any in-flight delivery to the disconnected consumer(s) outside
    // `TRACE_STATE` before returning to user space or signaling disconnect.
    // Also synchronize on `delivery` directly (when authorized) in case
    // `ETW_STOP_LOGGER` or `delete_etw_consumer` already removed the consumer
    // from `g.consumers` while a delivery is still finishing.
    for c in &dropped {
        c.drain_and_disconnect();
    }
    drop(dropped);
    if authorized {
        let mut disconnected = delivery.lock();
        *disconnected = true;
    }
    if !to_signal.is_empty() {
        signal_events(to_signal);
    }
    let _ = return_length.write_opt(0u32);
    Ok(STATUS_SUCCESS)
}

/// Handle `NtTraceControl(op = 27)`: bind the calling process's ETW
/// notification `KEVENT` handle.
fn handle_register_proc_event(
    rq: &Requestor<'_>,
    in_buf: UserInBuf<'_>,
    in_len: u32,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    if in_buf.is_null() || in_len < 4 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let ev_h = if in_len >= 8 {
        in_buf.read::<u64>()?
    } else {
        u64::from(in_buf.read::<u32>()?)
    };
    let (ev_obj, _) = handle::reference_typed::<KEVENT>(
        nk_ntabi::ob::Handle::from_u64(ev_h),
        0x2,
        rq.handle_mode(),
    )?;
    let pid = crate::ps::process::PsGetCurrentProcessId() as u64;
    let reg_res = {
        let mut g = TRACE_STATE.lock();
        if let Some(pe) = g.try_proc_entry_mut(pid) {
            if pe.event.is_some() {
                Err((STATUS_ALREADY_REGISTERED, ev_obj))
            } else {
                let has_pending = !pe.queue.is_empty();
                let wake = has_pending.then(|| ev_obj.clone());
                pe.event = Some(ev_obj);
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
            return Err(st);
        }
    };
    if let Some(ev) = wake {
        signal_events(alloc::vec![ev]);
    }
    let _ = return_length.write_opt(0u32);
    Ok(STATUS_SUCCESS)
}

/// Handle `NtTraceControl(op = 15)`: register a user-mode ETW provider GUID.
fn handle_register_um_guid(
    rq: &Requestor<'_>,
    in_buf: UserInBuf<'_>,
    in_len: u32,
    mut out_buf: UserOutBuf<'_>,
    out_len: u32,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    if in_buf.is_null()
        || out_buf.is_null()
        || (in_len as usize) < 24
        || (out_len as usize) < REGISTER_GUID_SIZE
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let copy_in = (in_len as usize).min(REGISTER_GUID_SIZE);
    let in_bytes = in_buf.capture_bytes(copy_in)?;
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&in_bytes[0..16]);
    let reg_index = read_u32_le(&in_bytes, 20);
    let reg_id = NEXT_REG_ID.fetch_add(1, Ordering::Relaxed);
    let pid = crate::ps::process::PsGetCurrentProcessId() as u64;

    let Some(obj_ref) = object::create_typed(EtwRegObject { reg_id }) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };

    let kernel_handle = handle::is_kernel_handle_open(rq.raw_mode(), 0);
    let h = handle::open_typed(
        &obj_ref,
        object::ETW_REG_TYPE.generic_all(),
        nk_ob::handles::Attributes {
            inherit: false,
            protect_from_close: false,
        },
        kernel_handle,
    )?
    .as_u64();

    let existing_enable = {
        let g = TRACE_STATE.read();
        if g.regs.len() >= MAX_REGS {
            drop(g);
            let _ = handle::close_for(h, rq.handle_mode());
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        g.enables
            .iter()
            .find(|e| e.guid == guid && e.is_enabled != 0)
            .copied()
    };

    let mut out = [0u8; REGISTER_GUID_SIZE];
    out[..copy_in].copy_from_slice(&in_bytes);
    write_u64_le(&mut out, 0x18, h);
    write_u32_le(
        &mut out,
        0x2C,
        u32::try_from(REGISTER_GUID_SIZE).unwrap_or(u32::MAX),
    );
    if let Some(en) = existing_enable {
        write_u32_le(&mut out, 0x70, en.is_enabled);
        out[0x74] = en.level;
        write_u32_le(&mut out, 0x78, en.enable_property | 0x40);
        write_u64_le(&mut out, 0x80, en.match_any);
        write_u64_le(&mut out, 0x88, en.match_all);
        write_u16_le(&mut out, 0x90, en.logger_id);
        out[0x92] = en.level;
        write_u32_le(
            &mut out,
            0x94,
            u32::try_from(en.match_any & u64::from(u32::MAX)).unwrap_or(0),
        );
        write_u32_le(&mut out, 0x98, en.is_enabled);
    }

    // Copy registration output BEFORE publishing to `g.regs` or signaling the
    // process notification thread, so a fault never leaves queued packets or a
    // half-initialized registration.
    if let Err(st) = out_buf.copy_from_slice(&out) {
        let _ = handle::close_for(h, rq.handle_mode());
        return Err(st);
    }

    let wake_ev = {
        let mut g = TRACE_STATE.lock();
        if g.regs.len() >= MAX_REGS || g.regs.try_reserve(1).is_err() {
            drop(g);
            let _ = handle::close_for(h, rq.handle_mode());
            return Err(STATUS_INSUFFICIENT_RESOURCES);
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
            write_u32_le(
                &mut pkt,
                0x04,
                u32::try_from(ENABLE_PACKET_MIN_SIZE).unwrap_or(u32::MAX),
            );
            write_u32_le(&mut pkt, 0x08, 1);
            write_u32_le(&mut pkt, 0x14, 1);
            write_u64_le(&mut pkt, 0x18, u64::from(reg_index));
            write_u32_le(&mut pkt, 0x24, u32::try_from(pid).unwrap_or(u32::MAX));
            pkt[0x28..0x38].copy_from_slice(&guid);
            write_u32_le(&mut pkt, 0x48, en.is_enabled);
            pkt[0x4C] = en.level;
            write_u16_le(&mut pkt, 0x4E, 0);
            write_u32_le(&mut pkt, 0x50, en.enable_property | 0x40);
            write_u64_le(&mut pkt, 0x58, en.match_any);
            write_u64_le(&mut pkt, 0x60, en.match_all);
            write_u16_le(&mut pkt, 0x68, en.logger_id);
            pkt[0x6A] = en.level;
            write_u32_le(
                &mut pkt,
                0x6C,
                u32::try_from(en.match_any & u64::from(u32::MAX)).unwrap_or(0),
            );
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
                .and_then(|pe| pe.event.as_ref().map(ObRef::clone_ref))
        } else {
            None
        }
    };

    if let Some(ev) = wake_ev {
        signal_events(alloc::vec![ev]);
    }
    let _ = return_length.write_opt(u32::try_from(REGISTER_GUID_SIZE).unwrap_or(u32::MAX));
    Ok(STATUS_SUCCESS)
}

/// Handle `NtTraceControl(op = 16)`: dequeue the next pending ETW notification
/// for the calling process.
fn handle_receive_notification(
    mut out_buf: UserOutBuf<'_>,
    out_len: u32,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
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
                    Dequeue::TooSmall(u32::try_from(need).unwrap_or(u32::MAX))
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
            let _ = return_length.write_opt(0u32);
            return Err(STATUS_NO_MORE_ENTRIES);
        }
        Dequeue::TooSmall(need) => {
            let _ = return_length.write_opt(need);
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        Dequeue::Packet(p, m) => (p, m),
    };
    if let Err(st) = out_buf.copy_from_slice(&pkt) {
        let wake = {
            let mut g = TRACE_STATE.lock();
            if let Some(pe) = g.try_proc_entry_mut(pid) {
                pe.queue.push_front(pkt);
                pe.event.as_ref().map(ObRef::clone_ref)
            } else {
                None
            }
        };
        if let Some(ev) = wake {
            signal_events(alloc::vec![ev]);
        }
        return Err(st);
    }
    let _ = return_length.write_opt(u32::try_from(pkt.len()).unwrap_or(u32::MAX));
    Ok(if more {
        STATUS_MORE_ENTRIES
    } else {
        STATUS_SUCCESS
    })
}

/// Handle `NtTraceControl(op = 17)`: send an ETW notification (primarily
/// `EtwNotificationTypeEnable = 3` from `EnableTraceEx2`).
fn handle_send_notification(
    rq: &Requestor<'_>,
    in_buf: UserInBuf<'_>,
    in_len: u32,
    mut out_buf: UserOutBuf<'_>,
    out_len: u32,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    if in_buf.is_null() || (in_len as usize) < NOTIFICATION_HEADER_SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let cap_in = (in_len as usize).min(16 * 1024);
    let in_bytes = in_buf.capture_bytes(cap_in)?;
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
            let is_admin = caller_can_control_etw(rq);
            let mut g = TRACE_STATE.lock();
            let Some(sess) = g.sessions.iter().find(|s| s.logger_id == logger_id) else {
                return Err(STATUS_WMI_INSTANCE_NOT_FOUND);
            };
            // Modifying session provider enables / injecting ETW notifications
            // requires ETW control privileges or session ownership (SEC-4).
            if !is_admin && sess.owner_pid != pid_caller {
                return Err(STATUS_ACCESS_DENIED);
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
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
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
                write_u32_le(
                    &mut pkt,
                    0x04,
                    u32::try_from(ENABLE_PACKET_MIN_SIZE).unwrap_or(u32::MAX),
                );
                write_u32_le(&mut pkt, 0x08, 1);
                write_u32_le(&mut pkt, 0x14, 1);
                write_u64_le(&mut pkt, 0x18, u64::from(*reg_index));
                write_u32_le(
                    &mut pkt,
                    0x24,
                    u32::try_from(pid_caller).unwrap_or(u32::MAX),
                );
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
                write_u32_le(
                    &mut pkt,
                    0x6C,
                    u32::try_from(raw_match_any & u64::from(u32::MAX)).unwrap_or(0),
                );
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
                    wakes.push(ev.clone_ref());
                }
            }
            (u32::try_from(targets.len()).unwrap_or(u32::MAX), wakes)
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
        out_buf.copy_from_slice(&hdr)?;
        u32::try_from(NOTIFICATION_HEADER_SIZE).unwrap_or(u32::MAX)
    } else {
        0u32
    };
    let _ = return_length.write_opt(copy_out);
    Ok(STATUS_SUCCESS)
}

/// Snapshot of a real-time consumer target for per-consumer locked delivery.
struct DeliveryTarget {
    logger_id: u16,
    buf_size_bytes: u32,
    seq: u64,
    delivery: Arc<PushLock<bool>>,
    proc_ref: ObRef<crate::ps::process::Process>,
    reserve_ptr: u64,
    reserve_size: u32,
    bitmap_ptr: u64,
    list_head_ptr: u64,
    buf_cnt_ptr: u64,
    data_ev: Option<ObRef<KEVENT>>,
}

/// Deliver one formatted event record (`EVENT_HEADER` + payload, 8-byte aligned)
/// into a consumer's `ReserveBufferSpace` and signal `DataAvailableEvent` when
/// transitioning `BufferListHead` from empty (`0`) to non-empty.
fn deliver_to_consumer(t: &DeliveryTarget, event_record: &[u8], qpc: i64) {
    let delivery_guard = t.delivery.lock();
    // If disconnect, `NtClose`, `ETW_STOP_LOGGER`, or process exit already
    // drained this consumer, do not touch its user VAs.
    if *delivery_guard {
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
    let Ok(filled_u32) = u32::try_from(filled) else {
        return;
    };
    write_u32_le(&mut buf, 0x00, t.buf_size_bytes);
    write_u32_le(&mut buf, 0x04, filled_u32);
    write_u32_le(&mut buf, 0x08, filled_u32 | 0x0001_0000);
    write_u64_le(&mut buf, 0x10, qpc as u64);
    write_u64_le(&mut buf, 0x18, t.seq);
    // `ClientContext` (`_ETW_BUFFER_CONTEXT`): ProcessorIndex=0, LoggerId at +2.
    write_u16_le(&mut buf, 0x28, 0);
    write_u16_le(&mut buf, 0x2A, t.logger_id);
    write_u32_le(&mut buf, 0x2C, 3); // EtwBufferStateFlush
    write_u32_le(&mut buf, 0x30, filled_u32);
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
        unsafe { wait::KeSetEvent(ev.as_ptr(), 0, 0) };
    }
}

/// Reclaim any ETW consumers, provider registrations, and notification state
/// owned by an exiting process without allocating on the teardown path (`ARCH-3`).
pub fn on_process_exit(pid: u64) {
    {
        let mut g = TRACE_STATE.lock();
        g.regs.retain(|r| r.pid != pid);
    }
    loop {
        let rem_c = {
            let mut g = TRACE_STATE.lock();
            g.consumers
                .iter()
                .position(|c| c.pid == pid)
                .map(|idx| g.consumers.swap_remove(idx))
        };
        match rem_c {
            Some(c) => {
                c.drain_and_disconnect();
                drop(c);
            }
            None => break,
        }
    }
    loop {
        let rem_p = {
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
pub(crate) fn trace_control<'s>(
    rq: &'s Requestor<'s>,
    operation: u32,
    in_buf: UserInBuf<'s>,
    in_len: u32,
    mut out_buf: UserOutBuf<'s>,
    out_len: u32,
    return_length: UserOut<'s, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    match operation {
        ETW_START_LOGGER | ETW_STOP_LOGGER | ETW_QUERY_LOGGER | ETW_UPDATE_LOGGER
        | ETW_FLUSH_LOGGER => handle_logger_control(
            rq,
            operation,
            in_buf,
            in_len,
            out_buf,
            out_len,
            return_length,
        ),
        ETW_REALTIME_CONNECT => {
            handle_realtime_connect(rq, in_buf, in_len, out_buf, out_len, return_length)
        }
        ETW_REALTIME_DISCONNECT_BY_HANDLE => {
            handle_realtime_disconnect(rq, in_buf, in_len, return_length)
        }
        ETW_REGISTER_UM_GUID => {
            handle_register_um_guid(rq, in_buf, in_len, out_buf, out_len, return_length)
        }
        ETW_RECEIVE_NOTIFICATION => handle_receive_notification(out_buf, out_len, return_length),
        ETW_SEND_NOTIFICATION => {
            if !caller_can_control_etw(rq) {
                return Err(STATUS_ACCESS_DENIED);
            }
            handle_send_notification(rq, in_buf, in_len, out_buf, out_len, return_length)
        }
        ETW_REGISTER_PROC_EVENT => handle_register_proc_event(rq, in_buf, in_len, return_length),
        ETW_GET_MAX_LOGGERS => {
            if out_buf.is_null() || out_len < 4 {
                let _ = return_length.write_opt(4u32);
                return Err(STATUS_BUFFER_TOO_SMALL);
            }
            out_buf.write::<u32>(u32::try_from(MAX_SESSIONS).unwrap_or(u32::MAX))?;
            let _ = return_length.write_opt(4u32);
            Ok(STATUS_SUCCESS)
        }
        _ => {
            let _ = return_length.write_opt(0u32);
            Ok(STATUS_SUCCESS)
        }
    }
}

/// `NtTraceEvent`: emit a user-mode ETW event and deliver it to any real-time
/// consumer attached to a session that has enabled the provider.
pub(crate) fn trace_event<'s>(
    rq: &'s Requestor<'s>,
    trace_handle: UserVa,
    flags: u32,
    field_size: u32,
    fields: UserInBuf<'s>,
) -> Result<NTSTATUS, NTSTATUS> {
    if fields.is_null() || field_size == 0 || field_size > 65536 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let raw = fields.capture_all()?;

    // Resolve provider GUID from `ETW_REG_TYPE` handle (fallback to header at +0x18).
    let mut guid_from_reg = None;
    if !trace_handle.is_null()
        && let Ok((obj, _)) = handle::reference_typed::<EtwRegObject>(
            nk_ntabi::ob::Handle::from_u64(trace_handle.as_u64()),
            0,
            rq.handle_mode(),
        )
    {
        let reg_id = obj.reg_id;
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
            return Ok(STATUS_SUCCESS);
        };
        let ud_count = read_u32_le(&raw, 0x54) as usize;
        let ud_ptr = usize::try_from(read_u64_le(&raw, 0x58)).unwrap_or(0);
        let mut payload = Vec::new();
        if ud_count > 0
            && ud_count <= 128
            && ud_ptr != 0
            // SAFETY: `ud_count` (+0x54) and `ud_ptr` (+0x58) come from the
            // single captured `raw` ETW descriptor snapshot (`SVC-4`).
            && let Ok(descs) = unsafe {
                rq.nested_in_buf(core::ptr::with_exposed_provenance(ud_ptr), ud_count * 16)
            }
            .capture_bytes(ud_count * 16)
        {
            for i in 0..ud_count {
                let off = i * 16;
                let d_ptr = usize::try_from(read_u64_le(&descs, off)).unwrap_or(0);
                let d_sz = read_u32_le(&descs, off + 8) as usize;
                let d_type = descs[off + 12];
                if d_type == 0
                    && d_ptr != 0
                    && d_sz > 0
                    && payload.len().saturating_add(d_sz) <= 32768
                    // SAFETY: `d_ptr` and `d_sz` come from the single captured
                    // `descs` snapshot (`SVC-4`); `UserMode` reads are probed.
                    && let Ok(chunk) = unsafe {
                        rq.nested_in_buf(core::ptr::with_exposed_provenance(d_ptr), d_sz)
                    }
                    .capture_bytes(d_sz)
                {
                    payload.extend_from_slice(&chunk);
                }
            }
        }
        let unaligned = EVENT_HEADER_SIZE + payload.len();
        let aligned = (unaligned + 7) & !7;
        let mut rec = crate::rt::try_zeroed_bytes(aligned)?;
        let unaligned_u16 = u16::try_from(unaligned).map_err(|_| STATUS_INVALID_PARAMETER)?;
        write_u16_le(&mut rec, 0x00, unaligned_u16);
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
        return Ok(STATUS_SUCCESS);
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
            return Ok(STATUS_SUCCESS);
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
                        logger_id: lid,
                        buf_size_bytes: buf_sz,
                        seq: c.seq,
                        delivery: Arc::clone(&c.delivery),
                        proc_ref: c.process.clone_ref(),
                        reserve_ptr: c.reserve_ptr,
                        reserve_size: c.reserve_size,
                        bitmap_ptr: c.bitmap_ptr,
                        list_head_ptr: c.buffer_list_head_ptr,
                        buf_cnt_ptr: c.buffer_count_ptr,
                        data_ev: c.data_available_event.as_ref().map(ObRef::clone_ref),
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
    Ok(STATUS_SUCCESS)
}

#[allow(dead_code)]
/// Verify per-consumer delivery isolation: holding one consumer's delivery
/// lock does not block `TRACE_STATE`, and a disconnected consumer skips
/// cross-process memory delivery cleanly.
pub(crate) fn per_consumer_delivery_test() -> Result<(), &'static str> {
    let d1 = Arc::new(PushLock::ranked(
        crate::ex::pushlock::PassiveRank::EtwDelivery,
        false,
    ));
    let d2 = Arc::new(PushLock::ranked(
        crate::ex::pushlock::PassiveRank::EtwDelivery,
        false,
    ));
    if Arc::ptr_eq(&d1, &d2) {
        return Err("per-consumer delivery gates aliased");
    }
    {
        let mut g1 = d1.lock();
        // `TRACE_STATE` remains independently acquirable while a consumer delivers.
        let _state = TRACE_STATE.read();
        *g1 = true;
    }
    let Ok((proc_ref, _)) = handle::reference_typed::<crate::ps::process::Process>(
        nk_ntabi::ob::Handle::CURRENT_PROCESS,
        0,
        nk_ob::handles::Mode::Kernel,
    ) else {
        return Err("failed to reference current process");
    };
    // With `*d1 == true` (disconnected), `deliver_to_consumer` must bail
    // before touching any user VA.
    let target = DeliveryTarget {
        logger_id: 1,
        buf_size_bytes: 4096,
        seq: 1,
        delivery: d1,
        proc_ref,
        reserve_ptr: 0x10000,
        reserve_size: 4096,
        bitmap_ptr: 0x20000,
        list_head_ptr: 0,
        buf_cnt_ptr: 0,
        data_ev: None,
    };
    deliver_to_consumer(&target, &[0u8; 16], 0);
    Ok(())
}
