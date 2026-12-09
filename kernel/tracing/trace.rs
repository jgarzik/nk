//! User-mode ETW trace sessions, provider registrations, enablement
//! notifications, and real-time event delivery (`NtTraceControl`, `NtTraceEvent`).

#![allow(non_snake_case)]

use crate::executive::pushlock::PushLock;
use crate::memory::pool::PoolArc;
use crate::object::event::signal_event_ref;
use crate::object::handle;
use crate::object::object::{self, ObRef, TypeProcedures};
use crate::syscall::capture::{Requestor, UserInBuf, UserOut, UserOutBuf, UserVa, nested_va_ptr};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};
use nk_ntabi::etw::{
    ETW_ENABLE_NOTIFICATION_PACKET, ETW_EVENT_HEADER, ETW_LAST_ENABLE_INFO,
    ETW_NOTIFICATION_HEADER, ETW_REALTIME_CONNECT_CONTEXT, ETW_REGISTER_GUID,
    ETW_REGISTER_GUID_INPUT, ETW_TRACE_ENABLE_INFO, ETW_TRACE_EVENT_INPUT, EVENT_DATA_DESCRIPTOR,
    GUID, WMI_BUFFER_HEADER, WMI_LOGGER_INFORMATION,
};
use nk_ntabi::io::UNICODE_STRING64;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::{
    NTSTATUS, NtResult, NtSuccess, STATUS_ACCESS_DENIED, STATUS_ALREADY_REGISTERED,
    STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_NO_MORE_ENTRIES, STATUS_OBJECT_NAME_COLLISION, STATUS_SUCCESS,
    STATUS_WMI_INSTANCE_NOT_FOUND,
};
use nk_pod::{FromBytes, IntoBytes};

/// Pool tag for per-consumer real-time ETW delivery locks (`'EtwD'`).
const TAG_ETW_DELIVERY: u32 = u32::from_le_bytes(*b"EtwD");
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
/// Maximum queued notification packets per process.
const MAX_PROC_NOTIF_QUEUE: usize = 256;
/// Maximum byte length of a logger or log-file string captured from `WMI_LOGGER_INFORMATION`.
const MAX_LOGGER_STRING_BYTES: usize = 2048;
/// Maximum consumer `ReserveBufferSpace` size (64 MiB).
const MAX_RESERVE_SIZE: u32 = 64 * 1024 * 1024;
/// Maximum ETW session buffer size in KiB (16 MiB).
const MAX_BUFFER_SIZE_KB: u32 = 16 * 1024;
/// Maximum user data descriptors gathered per `NtTraceEvent` call.
const MAX_EVENT_USER_DATA_COUNT: usize = 128;
/// Maximum gathered user payload bytes per `NtTraceEvent` call.
const MAX_EVENT_PAYLOAD: usize = 32 * 1024;
/// Fixed header size of `WMI_LOGGER_INFORMATION` on x64/arm64.
const WMI_LOGGER_INFO_SIZE: usize = size_of::<WMI_LOGGER_INFORMATION>();
/// Fixed size of `ETW_REALTIME_CONNECT_CONTEXT` on Windows 10 x64/arm64.
const REALTIME_CONNECT_SIZE: usize = size_of::<ETW_REALTIME_CONNECT_CONTEXT>();
/// Fixed size of `ETW_REGISTER_GUID_INPUT` (`op = 15` input header).
const REGISTER_GUID_INPUT_SIZE: usize = size_of::<ETW_REGISTER_GUID_INPUT>();
/// Fixed size of `ETW_REGISTER_GUID` (`op = 15`) on Windows 10 x64/arm64.
const REGISTER_GUID_SIZE: usize = size_of::<ETW_REGISTER_GUID>();
/// Fixed size of `ETW_NOTIFICATION_HEADER`.
const NOTIFICATION_HEADER_SIZE: usize = size_of::<ETW_NOTIFICATION_HEADER>();
/// Minimum size of an `EtwNotificationTypeEnable` packet (`0x48 + 0x30`).
const ENABLE_PACKET_MIN_SIZE: usize = size_of::<ETW_ENABLE_NOTIFICATION_PACKET>();
/// `WMI_BUFFER_HEADER` size (72 bytes).
const WMI_BUFFER_HEADER_SIZE: usize = size_of::<WMI_BUFFER_HEADER>();
/// `EVENT_HEADER` size (80 bytes).
const EVENT_HEADER_SIZE: usize = size_of::<ETW_EVENT_HEADER>();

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
/// `NtTraceEvent` flag mask for full `ETW_TRACE_EVENT_INPUT` descriptors.
const ETW_NT_FLAGS_TRACE_EVENT: u32 = 0x300;
/// `EVENT_DATA_DESCRIPTOR_TYPE_NONE`: ordinary user payload descriptor.
const EVENT_DATA_DESCRIPTOR_TYPE_NONE: u32 = 0;
/// `ETW_EVENT_HEADER.HeaderType` for full 64-bit ETW event headers.
const ETW_EVENT_HEADER_TYPE_FULL: u8 = 0x13;
/// `ETW_EVENT_HEADER.MarkerFlags` for full ETW events (`EVENT_HEADER_MARKER_64`).
const ETW_MARKER_FLAGS: u8 = 0xC0;
/// `WMI_BUFFER_HEADER.State`: `EtwBufferStateFlush`.
const ETW_BUFFER_STATE_FLUSH: u32 = 3;
/// `WMI_BUFFER_HEADER.BufferFlag`: `ETW_BUFFER_FLAG_FLUSH_MARKER | ETW_BUFFER_FLAG_NORMAL`.
const ETW_BUFFER_FLAG_FLUSH_MARKER_NORMAL: u16 = 0x0021;
/// `WMI_BUFFER_HEADER.BufferType`: `ETW_BUFFER_TYPE_GENERIC`.
const ETW_BUFFER_TYPE_GENERIC: u16 = 0;

/// Body of an `ETW_REG_TYPE` kernel object.
#[repr(C)]
struct EtwRegObject {
    reg_id: u64,
}

impl Drop for EtwRegObject {
    fn drop(&mut self) {
        let reg_id = self.reg_id;
        let mut g = TRACE_STATE.lock();
        g.regs.retain(|r| r.reg_id != reg_id);
        if g.regs.is_empty() {
            g.regs.shrink_to_fit();
        }
    }
}

// SAFETY: `ETW_REG_TYPE` bodies are `EtwRegObject` initialized before publication.
unsafe impl object::TypedBody for EtwRegObject {
    const TYPE: &'static object::ObjectType = &object::ETW_REG_TYPE;
}

// SAFETY: `EtwRegObject` contains a single immutable `u64` written once at
// creation and torn down via `Drop` only after the last reference is gone.
unsafe impl object::SafeBody for EtwRegObject {}

/// Body of an `ETW_CONSUMER_TYPE` kernel object backing `RealTimeConnectHandle`.
struct EtwConsumerObject {
    consumer_id: u64,
    owner_pid: u64,
    /// Shared per-consumer delivery gate (`false` = connected, `true` =
    /// disconnected). Stored on both the OB object and `RealtimeConsumer` so
    /// `handle_realtime_disconnect` and `Drop` always wait out any in-flight
    /// `deliver_to_consumer` even if another path already removed the consumer
    /// from `TRACE_STATE.consumers`.
    delivery: PoolArc<PushLock<bool>>,
}

impl Drop for EtwConsumerObject {
    fn drop(&mut self) {
        let consumer_id = self.consumer_id;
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
            let mut disconnected = self.delivery.lock();
            *disconnected = true;
        }
        if let Some(ev) = wake {
            signal_event_ref(&ev);
        }
    }
}

// SAFETY: `ETW_CONSUMER_TYPE` bodies are `EtwConsumerObject` initialized before publication.
unsafe impl object::TypedBody for EtwConsumerObject {
    const TYPE: &'static object::ObjectType = &object::ETW_CONSUMER_TYPE;
}

// SAFETY: `EtwConsumerObject` holds immutable `consumer_id`/`owner_pid` `u64`s
// and a `Sync` `PoolArc<PushLock<bool>>` initialized once before publication
// and torn down via `Drop` only after the last reference is gone.
unsafe impl object::SafeBody for EtwConsumerObject {}

struct RealtimeConsumer {
    consumer_id: u64,
    session_id: u64,
    pid: u64,
    logger_id: u16,
    /// Per-consumer delivery gate (`false` = connected, `true` = disconnected).
    /// Held only during buffer delivery to *this* consumer so a stalling user
    /// fault in one consumer never blocks unrelated deliveries or disconnects.
    delivery: PoolArc<PushLock<bool>>,
    reserve: crate::syscall::capture::DeferredUserRange,
    bitmap: crate::syscall::capture::DeferredUserRange,
    buffer_list_head: Option<crate::syscall::capture::DeferredUserRange>,
    buffer_count: Option<crate::syscall::capture::DeferredUserRange>,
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
    session_id: u64,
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
    next_session_id: u64,
    next_consumer_id: u64,
    next_reg_id: u64,
}

impl TraceState {
    const fn new() -> Self {
        Self {
            sessions: Vec::new(),
            consumers: Vec::new(),
            enables: Vec::new(),
            regs: Vec::new(),
            procs: Vec::new(),
            next_session_id: 1,
            next_consumer_id: 1,
            next_reg_id: 1,
        }
    }

    fn alloc_session_id(&mut self) -> u64 {
        let id = self.next_session_id;
        self.next_session_id = self.next_session_id.wrapping_add(1).max(1);
        id
    }

    fn alloc_consumer_id(&mut self) -> u64 {
        let id = self.next_consumer_id;
        self.next_consumer_id = self.next_consumer_id.wrapping_add(1).max(1);
        id
    }

    fn alloc_reg_id(&mut self) -> u64 {
        let id = self.next_reg_id;
        self.next_reg_id = self.next_reg_id.wrapping_add(1).max(1);
        id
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
    crate::executive::pushlock::PassiveRank::EtwState,
    TraceState::new(),
);

/// Register `ETW_REG_TYPE` and `ETW_CONSUMER_TYPE` object procedures during boot.
pub(crate) fn init() {
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::Kind::<EtwRegObject>::new().register(TypeProcedures::default());
    }
    // SAFETY: called once during single-threaded early boot before concurrent object creation.
    unsafe {
        object::Kind::<EtwConsumerObject>::new().register(TypeProcedures::default());
    }
}

/// Remove every real-time consumer attached to `session_id`, drain any
/// in-flight deliveries outside `TRACE_STATE`, and signal each consumer's
/// `DisconnectEvent` without allocating on the teardown path.
fn drain_consumers_for_session(session_id: u64) {
    loop {
        let removed = {
            let mut g = TRACE_STATE.lock();
            let item = g
                .consumers
                .iter()
                .position(|c| c.session_id == session_id)
                .map(|idx| g.consumers.swap_remove(idx));
            if g.consumers.is_empty() {
                g.consumers.shrink_to_fit();
            }
            item
        };
        let Some(c) = removed else {
            break;
        };
        let wake = c.disconnect_event.as_ref().map(ObRef::clone_ref);
        c.drain_and_disconnect();
        drop(c);
        if let Some(ev) = wake {
            signal_event_ref(&ev);
        }
    }
}

/// Build an `ETW_ENABLE_NOTIFICATION_PACKET` serialized into a fallible byte `Vec`.
#[allow(clippy::too_many_arguments)]
fn build_enable_packet(
    reg_index: u32,
    source_pid: u64,
    dest_guid: [u8; 16],
    source_guid: [u8; 16],
    is_enabled: u32,
    level: u8,
    enable_property: u32,
    match_any: u64,
    match_all: u64,
    logger_id: u16,
    last_level: u8,
    last_match_any_low: u32,
) -> Option<Vec<u8>> {
    let mut pkt: ETW_ENABLE_NOTIFICATION_PACKET = nk_pod::zeroed();
    pkt.Header.NotificationType = ETW_NOTIFICATION_TYPE_ENABLE;
    pkt.Header.NotificationSize = u32::try_from(ENABLE_PACKET_MIN_SIZE).unwrap_or(u32::MAX);
    pkt.Header.Offset = 1;
    pkt.Header.ReplyObjectOrCount = 1;
    pkt.Header.RegHandle = u64::from(reg_index);
    pkt.Header.SourceProcessId = u32::try_from(source_pid).unwrap_or(u32::MAX);
    pkt.Header.DestinationGuid = dest_guid;
    pkt.Header.SourceGuid = source_guid;
    pkt.EnableInfo = ETW_TRACE_ENABLE_INFO {
        IsEnabled: is_enabled,
        Level: level,
        Reserved1: 0,
        LoggerId: 0,
        EnableProperty: enable_property | 0x40,
        Reserved2: 0,
        MatchAnyKeyword: match_any,
        MatchAllKeyword: match_all,
    };
    pkt.LastEnable = ETW_LAST_ENABLE_INFO {
        LoggerId: logger_id,
        Level: last_level,
        Reserved1: 0,
        MatchAnyLow: last_match_any_low,
        IsEnabled: is_enabled,
        Reserved2: 0,
    };
    let mut bytes = crate::rt::try_zeroed_bytes(ENABLE_PACKET_MIN_SIZE).ok()?;
    bytes.copy_from_slice(pkt.as_bytes());
    Some(bytes)
}

/// Extract a `UNICODE_STRING64` referenced inside `WMI_LOGGER_INFORMATION`.
fn read_logger_string<'s>(
    rq: &'s Requestor<'s>,
    in_bytes: &[u8],
    in_base_addr: usize,
    us: UNICODE_STRING64,
) -> Result<Vec<u16>, NTSTATUS> {
    let byte_len = usize::from(us.Length) & !1;
    if byte_len == 0 || us.Buffer == 0 {
        return Ok(Vec::new());
    }
    if byte_len > MAX_LOGGER_STRING_BYTES {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let buf_ptr = usize::try_from(us.Buffer).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let owned;
    let raw: &[u8] = if buf_ptr < in_bytes.len()
        && buf_ptr.saturating_add(byte_len) <= in_bytes.len()
    {
        &in_bytes[buf_ptr..buf_ptr + byte_len]
    } else if in_base_addr != 0
        && buf_ptr >= in_base_addr
        && (buf_ptr - in_base_addr).saturating_add(byte_len) <= in_bytes.len()
    {
        let rel = buf_ptr - in_base_addr;
        &in_bytes[rel..rel + byte_len]
    } else {
        // SAFETY: `byte_len` and `buf_ptr` come from the single captured
        // `in_bytes` snapshot; `UserMode` reads are probed.
        owned = unsafe { rq.nested_in_buf(nested_va_ptr(UserVa::from_usize(buf_ptr)), byte_len) }
            .capture_bytes(byte_len)?;
        &owned
    };
    let mut out = crate::rt::try_vec_with_capacity::<u16>(raw.len() / 2)?;
    for &ch in raw.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(ch);
        if u == 0 {
            break;
        }
        out.push(u);
    }
    Ok(out)
}

/// Populate `out_bytes` (`>= WMI_LOGGER_INFO_SIZE`) from `session`.
fn fill_logger_info(session: &TraceSession, out_bytes: &mut [u8], out_base_addr: usize) -> usize {
    let mut info =
        WMI_LOGGER_INFORMATION::read_from_prefix(out_bytes).unwrap_or_else(nk_pod::zeroed);
    info.Wnode.HistoricalContext = u64::from(session.logger_id);
    info.Wnode.Guid = GUID::read_from(&session.guid).unwrap_or_else(nk_pod::zeroed);
    info.Wnode.ClientContext = session.client_context;
    info.BufferSize = session.buffer_size_kb;
    info.MinimumBuffers = session.min_buffers;
    info.MaximumBuffers = session.max_buffers;
    info.MaximumFileSize = session.max_file_size;
    info.LogFileMode = session.log_file_mode;
    info.FlushTimer = session.flush_timer;
    info.EnableFlags = session.enable_flags;
    info.AgeLimit = session.age_limit;
    info.NumberOfBuffers = session.min_buffers;
    info.FreeBuffers = session.min_buffers;
    info.EventsLost = session.events_lost;
    info.BuffersWritten = session.buffers_written;

    let mut cursor = WMI_LOGGER_INFO_SIZE;
    let write_us = |dst: &mut [u8], cur: &mut usize, us: &mut UNICODE_STRING64, s: &[u16]| {
        if s.is_empty() {
            us.Length = 0;
            return;
        }
        let byte_len = s.len() * 2;
        let need = byte_len + 2;
        let existing_ptr = usize::try_from(us.Buffer).unwrap_or(0);
        let existing_max = usize::from(us.MaximumLength);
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
            dst[rel..rel + byte_len].copy_from_slice(nk_pod::as_bytes_slice(s));
            dst[rel + byte_len..rel + need].fill(0);
            us.Length = u16::try_from(byte_len).unwrap_or(u16::MAX);
            us.MaximumLength = u16::try_from(need).unwrap_or(u16::MAX);
            us.Buffer = out_base_addr.wrapping_add(rel) as u64;
            if rel.saturating_add(need) > *cur {
                *cur = rel.saturating_add(need);
            }
        }
    };
    write_us(
        out_bytes,
        &mut cursor,
        &mut info.LoggerName,
        &session.name_u16,
    );
    write_us(
        out_bytes,
        &mut cursor,
        &mut info.LogFileName,
        &session.log_file_u16,
    );
    let total = cursor.max(WMI_LOGGER_INFO_SIZE).min(out_bytes.len());
    info.Wnode.BufferSize = u32::try_from(total).unwrap_or(u32::MAX);
    out_bytes[..WMI_LOGGER_INFO_SIZE].copy_from_slice(info.as_bytes());
    total
}

/// Verify whether the calling thread is authorized to administer ETW trace
/// sessions: `KernelMode`, `SeSystemProfilePrivilege`, `SeTcbPrivilege`,
/// `SYSTEM`, or `Administrators` membership.
fn caller_can_control_etw(rq: &Requestor<'_>) -> bool {
    if !rq.is_user() {
        return true;
    }
    if crate::security::access::has_privilege_id(
        nk_security::token::SE_SYSTEM_PROFILE_PRIVILEGE,
        rq,
    ) || crate::security::access::has_privilege_id(nk_security::token::SE_TCB_PRIVILEGE, rq)
    {
        return true;
    }
    // Check effective token for SYSTEM or enabled Administrators group.
    crate::security::token::snapshot_current_effective().is_some_and(|tok| {
        tok.user.sid.as_slice() == nk_security::token::LOCAL_SYSTEM
            || tok.groups.iter().any(|g| {
                (g.attributes & nk_security::token::SE_GROUP_ENABLED) != 0
                    && (g.sid.as_slice() == nk_security::token::ADMINISTRATORS
                        || g.sid.as_slice() == nk_security::token::LOCAL_SYSTEM)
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
) -> NtResult {
    if in_buf.is_null() || (in_len as usize) < WMI_LOGGER_INFO_SIZE {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let in_base_addr = in_buf.addr();
    let cap_in = (in_len as usize).min(16 * 1024);
    let in_bytes = in_buf.capture_bytes(cap_in)?;
    let in_info = WMI_LOGGER_INFORMATION::read_from_prefix(&in_bytes)
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let req_logger_id = u16::try_from(in_info.Wnode.HistoricalContext & 0xFFFF).unwrap_or(0);
    let mut guid = [0u8; 16];
    guid.copy_from_slice(in_info.Wnode.Guid.as_bytes());
    let name_u16 = read_logger_string(rq, &in_bytes, in_base_addr, in_info.LoggerName)?;
    let mut name_lower = crate::rt::try_utf16_lossy(&name_u16)?;
    name_lower.make_ascii_lowercase();
    let log_file_u16 = read_logger_string(rq, &in_bytes, in_base_addr, in_info.LogFileName)?;

    let mut out_bytes = if !out_buf.is_null() && (out_len as usize) >= WMI_LOGGER_INFO_SIZE {
        let cap_out = (out_len as usize).min(16 * 1024);
        let mut v = crate::rt::try_zeroed_bytes(cap_out)?;
        let copy_n = in_bytes.len().min(cap_out);
        v[..copy_n].copy_from_slice(&in_bytes[..copy_n]);
        Some(v)
    } else {
        None
    };

    let caller_pid = crate::process::process::current_pid() as u64;
    let is_admin = caller_can_control_etw(rq);
    if operation == ETW_START_LOGGER && !is_admin {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    let mut stopped_session_id: Option<u64> = None;
    let mut started_session: Option<(u16, u64)> = None;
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
                        let session_id = g.alloc_session_id();
                        let buf_kb = in_info.BufferSize;
                        let min_b = in_info.MinimumBuffers;
                        let max_b = in_info.MaximumBuffers;
                        let session = TraceSession {
                            session_id,
                            logger_id: id,
                            owner_pid: caller_pid,
                            name_u16,
                            name_lower,
                            log_file_u16,
                            guid,
                            client_context: in_info.Wnode.ClientContext,
                            buffer_size_kb: if buf_kb == 0 {
                                64
                            } else {
                                buf_kb.clamp(1, MAX_BUFFER_SIZE_KB)
                            },
                            min_buffers: if min_b == 0 { 2 } else { min_b },
                            max_buffers: if max_b == 0 { 24 } else { max_b },
                            max_file_size: in_info.MaximumFileSize,
                            log_file_mode: in_info.LogFileMode,
                            flush_timer: in_info.FlushTimer,
                            enable_flags: in_info.EnableFlags,
                            age_limit: in_info.AgeLimit,
                            buffers_written: 0,
                            events_lost: 0,
                        };
                        let n = if let Some(ref mut ob) = out_bytes {
                            fill_logger_info(&session, ob, out_buf.addr())
                        } else {
                            0
                        };
                        g.sessions.push(session);
                        started_session = Some((id, session_id));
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
                        g.enables.retain(|e| e.logger_id != removed.logger_id);
                        if g.sessions.is_empty() {
                            g.sessions.shrink_to_fit();
                        }
                        if g.enables.is_empty() {
                            g.enables.shrink_to_fit();
                        }
                        stopped_session_id = Some(removed.session_id);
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
                        let new_mode = in_info.LogFileMode;
                        if new_mode != 0 {
                            s.log_file_mode = new_mode;
                        }
                        s.flush_timer = in_info.FlushTimer;
                        s.enable_flags = in_info.EnableFlags;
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
    if let Some(sid) = stopped_session_id {
        drain_consumers_for_session(sid);
    }
    if status == STATUS_SUCCESS
        && let Some(ob) = out_bytes
        && !out_buf.is_null()
        && ret_len > 0
        && let Err(st) = out_buf.copy_from_slice(&ob[..ret_len])
    {
        if let Some((id, sid)) = started_session {
            {
                let mut g = TRACE_STATE.lock();
                if let Some(pos) = g.sessions.iter().position(|s| s.session_id == sid) {
                    g.sessions.swap_remove(pos);
                    g.enables.retain(|e| e.logger_id != id);
                    if g.sessions.is_empty() {
                        g.sessions.shrink_to_fit();
                    }
                    if g.enables.is_empty() {
                        g.enables.shrink_to_fit();
                    }
                }
            }
            drain_consumers_for_session(sid);
        }
        return Err(st.into());
    }
    return_length
        .write_opt(u32::try_from(ret_len).unwrap_or(u32::MAX))
        .ok();
    NtSuccess::from_status(status)
}

/// Handle `NtTraceControl(EtwRealtimeConnectCode = 11)`.
fn handle_realtime_connect(
    rq: &Requestor<'_>,
    in_buf: UserInBuf<'_>,
    in_len: u32,
    mut out_buf: UserOutBuf<'_>,
    out_len: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if in_buf.is_null() || (in_len as usize) < REALTIME_CONNECT_SIZE {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if out_buf.is_null() || (out_len as usize) < REALTIME_CONNECT_SIZE {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    let mut ctx: ETW_REALTIME_CONNECT_CONTEXT = in_buf.read()?;
    let logger_id = u16::try_from(ctx.LoggerId & 0xFFFF).unwrap_or(0);
    let reserve_size = ctx.ReserveBufferSpaceSize;
    let reserve_ptr = UserVa::from_u64(ctx.ReserveBufferSpace);
    let bitmap_ptr = UserVa::from_u64(ctx.BitMapBuffer);
    let disc_h = ctx.DisconnectEvent;
    let data_h = ctx.DataAvailableEvent;
    let list_head_ptr = UserVa::from_u64(ctx.BufferListHead);
    let buf_cnt_ptr = UserVa::from_u64(ctx.BufferCount);
    if reserve_size < 4096 || (reserve_size & 0xFFF) != 0 || reserve_size > MAX_RESERVE_SIZE {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let cp = crate::process::process::CurrentProcess::get()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let reserve = crate::syscall::capture::DeferredUserRange::new(
        reserve_ptr,
        reserve_size as usize,
        4096,
        &cp,
    )?;
    let total_pages = (reserve_size as usize) / 4096;
    let bm_bytes = total_pages.div_ceil(32).max(1) * 4;
    let bitmap = crate::syscall::capture::DeferredUserRange::new(bitmap_ptr, bm_bytes, 4, &cp)?;
    let buffer_list_head = if list_head_ptr.is_null() {
        None
    } else {
        Some(crate::syscall::capture::DeferredUserRange::new(
            list_head_ptr,
            8,
            8,
            &cp,
        )?)
    };
    let buffer_count = if buf_cnt_ptr.is_null() {
        None
    } else {
        Some(crate::syscall::capture::DeferredUserRange::new(
            buf_cnt_ptr,
            4,
            4,
            &cp,
        )?)
    };

    let ref_event = |h: u64| -> Result<Option<ObRef<KEVENT>>, NTSTATUS> {
        if h == 0 {
            return Ok(None);
        }
        let obj = handle::lookup::<KEVENT, object::EventModifyState>(
            nk_ntabi::ob::Handle::from_u64(h),
            rq,
        )?
        .into_inner();
        Ok(Some(obj))
    };
    let disconnect_event = ref_event(disc_h)?;
    let data_available_event = ref_event(data_h)?;

    let pid = crate::process::process::current_pid() as u64;
    let is_admin = caller_can_control_etw(rq);
    // Validate session existence, ownership, and capacity before allocating a
    // consumer object or touching the caller's output buffer.
    let (session_id, consumer_id) = {
        let mut g = TRACE_STATE.lock();
        let Some(sess) = g.sessions.iter().find(|s| s.logger_id == logger_id) else {
            drop(g);
            drop((disconnect_event, data_available_event));
            return Err(nk_ntabi::nt_err!(STATUS_WMI_INSTANCE_NOT_FOUND));
        };
        if !is_admin && sess.owner_pid != pid {
            drop(g);
            drop((disconnect_event, data_available_event));
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
        if g.consumers.len() >= MAX_CONSUMERS {
            drop(g);
            drop((disconnect_event, data_available_event));
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        let sid = sess.session_id;
        let cid = g.alloc_consumer_id();
        (sid, cid)
    };

    let delivery = PoolArc::try_new(
        TAG_ETW_DELIVERY,
        PushLock::ranked(crate::executive::pushlock::PassiveRank::EtwDelivery, false),
    )?;
    let Some(obj_ref) = object::create_in_place(object::InitValue(EtwConsumerObject {
        consumer_id,
        owner_pid: pid,
        delivery: delivery.clone(),
    })) else {
        drop((disconnect_event, data_available_event));
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };

    let kernel_handle = handle::is_kernel_handle_open(rq, 0);
    let pending = match handle::PendingHandle::reserve_typed(
        &obj_ref,
        object::ETW_CONSUMER_TYPE.generic_all(),
        nk_object::handles::Attributes {
            inherit: false,
            protect_from_close: false,
        },
        kernel_handle,
    ) {
        Ok(p) => p,
        Err(st) => {
            drop((obj_ref, disconnect_event, data_available_event));
            return Err(st.into());
        }
    };
    let connect_handle = pending.handle().as_u64();

    let sys_time = crate::kcore::time::system_time();
    let perf = u64::try_from(crate::kcore::time::performance_counter()).unwrap_or(0);
    ctx.RealTimeConnectHandle = connect_handle;
    ctx.SystemTime = sys_time;
    ctx.PerfCounter = perf;
    // Copy the connection context out to the caller BEFORE inserting the
    // consumer or publishing the reserved handle so a copy-out fault leaves
    // neither a live handle nor a consumer entry.
    if let Err(st) = out_buf.copy_from_slice(ctx.as_bytes()) {
        drop((pending, obj_ref, disconnect_event, data_available_event));
        return Err(st.into());
    }

    let consumer = RealtimeConsumer {
        consumer_id,
        session_id,
        pid,
        logger_id,
        delivery,
        reserve,
        bitmap,
        buffer_list_head,
        buffer_count,
        disconnect_event,
        data_available_event,
        seq: 0,
    };
    let insert_res = {
        let mut g = TRACE_STATE.lock();
        if let Some(sess) = g
            .sessions
            .iter()
            .find(|s| s.logger_id == logger_id && s.session_id == session_id)
        {
            if !is_admin && sess.owner_pid != pid {
                Err((STATUS_ACCESS_DENIED, consumer))
            } else if g.consumers.len() >= MAX_CONSUMERS || g.consumers.try_reserve(1).is_err() {
                Err((STATUS_INSUFFICIENT_RESOURCES, consumer))
            } else {
                g.consumers.push(consumer);
                Ok(())
            }
        } else {
            Err((STATUS_WMI_INSTANCE_NOT_FOUND, consumer))
        }
    };
    if let Err((st, consumer)) = insert_res {
        drop((pending, obj_ref, consumer));
        return Err(st.into());
    }
    if let Err(st) = pending.publish() {
        let removed = {
            let mut g = TRACE_STATE.lock();
            let item = g
                .consumers
                .iter()
                .position(|c| c.consumer_id == consumer_id)
                .map(|i| g.consumers.swap_remove(i));
            if g.consumers.is_empty() {
                g.consumers.shrink_to_fit();
            }
            item
        };
        if let Some(c) = removed {
            c.drain_and_disconnect();
            drop(c);
        }
        drop(obj_ref);
        return Err(st.into());
    }
    drop(obj_ref);
    return_length
        .write_opt(u32::try_from(REALTIME_CONNECT_SIZE).unwrap_or(u32::MAX))
        .ok();
    Ok(NtSuccess::SUCCESS)
}

/// Handle `NtTraceControl(EtwRealtimeDisconnectConsumerByHandle = 14)`.
fn handle_realtime_disconnect(
    rq: &Requestor<'_>,
    in_buf: UserInBuf<'_>,
    in_len: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if in_buf.is_null() || in_len < 8 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let ch = in_buf.read::<u64>()?;
    let obj = handle::lookup::<EtwConsumerObject, handle::NoAccess>(
        nk_ntabi::ob::Handle::from_u64(ch),
        rq,
    )?;
    let consumer_id = obj.consumer_id;
    let owner_pid = obj.owner_pid;
    let delivery = obj.delivery.clone();
    drop(obj);

    let caller_pid = crate::process::process::current_pid() as u64;
    if rq.is_user() && owner_pid != caller_pid {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }

    // Drain any in-flight delivery to the disconnected consumer outside
    // `TRACE_STATE` before returning to user space or signaling disconnect.
    // Also synchronize on `delivery` directly in case `ETW_STOP_LOGGER` or
    // `EtwConsumerObject::drop` already removed the consumer from `g.consumers`
    // while a delivery is still finishing.
    let mut drained_any = false;
    loop {
        let removed = {
            let mut g = TRACE_STATE.lock();
            let item = g
                .consumers
                .iter()
                .position(|c| c.consumer_id == consumer_id)
                .map(|idx| g.consumers.swap_remove(idx));
            if g.consumers.is_empty() {
                g.consumers.shrink_to_fit();
            }
            item
        };
        let Some(c) = removed else {
            break;
        };
        drained_any = true;
        let wake = c.disconnect_event.as_ref().map(ObRef::clone_ref);
        c.drain_and_disconnect();
        drop(c);
        if let Some(ev) = wake {
            signal_event_ref(&ev);
        }
    }
    if !drained_any {
        let mut disconnected = delivery.lock();
        *disconnected = true;
    }
    return_length.write_opt(0u32).ok();
    Ok(NtSuccess::SUCCESS)
}

/// Handle `NtTraceControl(op = 27)`: bind the calling process's ETW
/// notification `KEVENT` handle.
fn handle_register_proc_event(
    rq: &Requestor<'_>,
    in_buf: UserInBuf<'_>,
    in_len: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if in_buf.is_null() || in_len < 4 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let ev_h = if in_len >= 8 {
        in_buf.read::<u64>()?
    } else {
        u64::from(in_buf.read::<u32>()?)
    };
    let ev_obj = handle::lookup::<KEVENT, object::EventModifyState>(
        nk_ntabi::ob::Handle::from_u64(ev_h),
        rq,
    )?
    .into_inner();
    let pid = crate::process::process::current_pid() as u64;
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
            return Err(st.into());
        }
    };
    if let Some(ev) = wake {
        signal_event_ref(&ev);
    }
    return_length.write_opt(0u32).ok();
    Ok(NtSuccess::SUCCESS)
}

/// Handle `NtTraceControl(op = 15)`: register a user-mode ETW provider GUID.
fn handle_register_um_guid(
    rq: &Requestor<'_>,
    in_buf: UserInBuf<'_>,
    in_len: u32,
    mut out_buf: UserOutBuf<'_>,
    out_len: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if in_buf.is_null()
        || out_buf.is_null()
        || (in_len as usize) < REGISTER_GUID_INPUT_SIZE
        || (out_len as usize) < REGISTER_GUID_SIZE
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let copy_in = (in_len as usize).min(REGISTER_GUID_SIZE);
    let in_bytes = in_buf.capture_bytes(copy_in)?;
    let in_hdr = ETW_REGISTER_GUID_INPUT::read_from_prefix(&in_bytes)
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let guid = in_hdr.Guid;
    let reg_index = in_hdr.RegIndex;
    let pid = crate::process::process::current_pid() as u64;

    // Validate capacity and snapshot existing enablement before allocating an
    // OB object or reserving a handle.
    let (reg_id, existing_enable) = {
        let mut g = TRACE_STATE.lock();
        if g.regs.len() >= MAX_REGS {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        let existing = g
            .enables
            .iter()
            .find(|e| e.guid == guid && e.is_enabled != 0)
            .copied();
        let id = g.alloc_reg_id();
        (id, existing)
    };

    let Some(obj_ref) = object::create_in_place(object::InitValue(EtwRegObject { reg_id })) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };

    let kernel_handle = handle::is_kernel_handle_open(rq, 0);
    let pending = handle::PendingHandle::reserve_typed(
        &obj_ref,
        object::ETW_REG_TYPE.generic_all(),
        nk_object::handles::Attributes {
            inherit: false,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    let h = pending.handle().as_u64();

    let mut out_raw = [0u8; REGISTER_GUID_SIZE];
    out_raw[..copy_in].copy_from_slice(&in_bytes);
    let mut out = ETW_REGISTER_GUID::read_from(&out_raw).unwrap_or_else(nk_pod::zeroed);
    out.RegHandle = h;
    out.Size = u32::try_from(REGISTER_GUID_SIZE).unwrap_or(u32::MAX);
    if let Some(en) = existing_enable {
        out.EnableInfo = ETW_TRACE_ENABLE_INFO {
            IsEnabled: en.is_enabled,
            Level: en.level,
            Reserved1: 0,
            LoggerId: 0,
            EnableProperty: en.enable_property | 0x40,
            Reserved2: 0,
            MatchAnyKeyword: en.match_any,
            MatchAllKeyword: en.match_all,
        };
        out.LastEnable = ETW_LAST_ENABLE_INFO {
            LoggerId: en.logger_id,
            Level: en.level,
            Reserved1: 0,
            MatchAnyLow: u32::try_from(en.match_any & u64::from(u32::MAX)).unwrap_or(0),
            IsEnabled: en.is_enabled,
            Reserved2: 0,
        };
    }

    // Copy registration output BEFORE publishing to `g.regs` or committing the
    // reserved handle, so a fault never leaves queued packets, a registration
    // entry, or a live handle behind.
    out_buf.copy_from_slice(out.as_bytes())?;

    {
        let mut g = TRACE_STATE.lock();
        if g.regs.len() >= MAX_REGS || g.regs.try_reserve(1).is_err() {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        g.regs.push(UserRegEntry {
            reg_id,
            pid,
            guid,
            reg_index,
        });
    }

    if let Err(st) = pending.publish() {
        let mut g = TRACE_STATE.lock();
        if let Some(i) = g.regs.iter().position(|r| r.reg_id == reg_id) {
            g.regs.swap_remove(i);
            if g.regs.is_empty() {
                g.regs.shrink_to_fit();
            }
        }
        return Err(st.into());
    }

    // Enqueue matching enable notifications only after `pending.publish()`
    // succeeds so a failed handle commit never leaves stale queued packets.
    let wake_ev = {
        let mut g = TRACE_STATE.lock();
        let mut queued_any = false;
        for i in 0..g.enables.len() {
            let en = g.enables[i];
            if en.guid != guid || en.is_enabled == 0 {
                continue;
            }
            let Some(pkt) = build_enable_packet(
                reg_index,
                pid,
                guid,
                [0u8; 16],
                en.is_enabled,
                en.level,
                en.enable_property,
                en.match_any,
                en.match_all,
                en.logger_id,
                en.level,
                u32::try_from(en.match_any & u64::from(u32::MAX)).unwrap_or(0),
            ) else {
                break;
            };
            if let Some(pe) = g.try_proc_entry_mut(pid)
                && pe.queue.len() < MAX_PROC_NOTIF_QUEUE
                && pe.queue.try_reserve(1).is_ok()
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
        signal_event_ref(&ev);
    }
    return_length
        .write_opt(u32::try_from(REGISTER_GUID_SIZE).unwrap_or(u32::MAX))
        .ok();
    Ok(NtSuccess::SUCCESS)
}

/// Handle `NtTraceControl(op = 16)`: dequeue the next pending ETW notification
/// for the calling process.
fn handle_receive_notification(
    mut out_buf: UserOutBuf<'_>,
    out_len: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    let pid = crate::process::process::current_pid() as u64;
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
                } else if let Some(pkt) = g.procs[pos].queue.pop_front() {
                    let more = !g.procs[pos].queue.is_empty();
                    if !more && g.procs[pos].event.is_none() {
                        g.procs.swap_remove(pos);
                        if g.procs.is_empty() {
                            g.procs.shrink_to_fit();
                        }
                    }
                    Dequeue::Packet(pkt, more)
                } else {
                    Dequeue::Empty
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
            return_length.write_opt(0u32).ok();
            return Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES));
        }
        Dequeue::TooSmall(need) => {
            return_length.write_opt(need).ok();
            return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
        }
        Dequeue::Packet(p, m) => (p, m),
    };
    if let Err(st) = out_buf.copy_from_slice(&pkt) {
        let wake = {
            let mut g = TRACE_STATE.lock();
            if let Some(pe) = g.try_proc_entry_mut(pid)
                && pe.queue.try_reserve(1).is_ok()
            {
                pe.queue.push_front(pkt);
                pe.event.as_ref().map(ObRef::clone_ref)
            } else {
                None
            }
        };
        if let Some(ev) = wake {
            signal_event_ref(&ev);
        }
        return Err(st.into());
    }
    return_length
        .write_opt(u32::try_from(pkt.len()).unwrap_or(u32::MAX))
        .ok();
    Ok(if more {
        NtSuccess::MORE_ENTRIES
    } else {
        NtSuccess::SUCCESS
    })
}

/// Handle `NtTraceControl(op = 17)`: send an ETW notification (primarily
/// `EtwNotificationTypeEnable = 3` from `EnableTraceEx2`).
///
/// Caller authorization (`caller_can_control_etw`) is enforced by
/// [`trace_control`] before dispatching here.
fn handle_send_notification(
    in_buf: UserInBuf<'_>,
    in_len: u32,
    mut out_buf: UserOutBuf<'_>,
    out_len: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if in_buf.is_null() || (in_len as usize) < NOTIFICATION_HEADER_SIZE {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let cap_in = (in_len as usize).min(16 * 1024);
    let in_bytes = in_buf.capture_bytes(cap_in)?;
    let in_hdr = ETW_NOTIFICATION_HEADER::read_from_prefix(&in_bytes)
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let ntype = in_hdr.NotificationType;
    let dest_guid = in_hdr.DestinationGuid;

    let (notify_count, wakes) = if ntype == ETW_NOTIFICATION_TYPE_ENABLE
        && let Some(in_pkt) = ETW_ENABLE_NOTIFICATION_PACKET::read_from_prefix(&in_bytes)
    {
        let is_enabled = in_pkt.EnableInfo.IsEnabled;
        let raw_level = in_pkt.EnableInfo.Level;
        let logger_id = in_pkt.EnableInfo.LoggerId;
        let enable_property = in_pkt.EnableInfo.EnableProperty;
        let raw_match_any = in_pkt.EnableInfo.MatchAnyKeyword;
        let match_all = in_pkt.EnableInfo.MatchAllKeyword;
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

        let pid_caller = crate::process::process::current_pid() as u64;
        let mut g = TRACE_STATE.lock();
        if !g.sessions.iter().any(|s| s.logger_id == logger_id) {
            return Err(nk_ntabi::nt_err!(STATUS_WMI_INSTANCE_NOT_FOUND));
        }
        if is_enabled == 0 {
            g.enables
                .retain(|e| !(e.guid == dest_guid && e.logger_id == logger_id));
            if g.enables.is_empty() {
                g.enables.shrink_to_fit();
            }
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
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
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

        let mut notify_count = 0u32;
        let mut wake_pids = Vec::new();
        for i in 0..g.regs.len() {
            if g.regs[i].guid != dest_guid {
                continue;
            }
            notify_count = notify_count.saturating_add(1);
            let pid = g.regs[i].pid;
            let reg_index = g.regs[i].reg_index;
            let Some(pkt) = build_enable_packet(
                reg_index,
                pid_caller,
                dest_guid,
                in_hdr.SourceGuid,
                is_enabled,
                level,
                enable_property,
                match_any,
                match_all,
                logger_id,
                raw_level,
                u32::try_from(raw_match_any & u64::from(u32::MAX)).unwrap_or(0),
            ) else {
                break;
            };
            if let Some(pe) = g.try_proc_entry_mut(pid)
                && pe.queue.len() < MAX_PROC_NOTIF_QUEUE
                && pe.queue.try_reserve(1).is_ok()
            {
                pe.queue.push_back(pkt);
                if !wake_pids.contains(&pid) && wake_pids.try_reserve(1).is_ok() {
                    wake_pids.push(pid);
                }
            }
        }
        let mut wakes = Vec::new();
        for pid in wake_pids {
            if let Some(pe) = g.procs.iter().find(|p| p.pid == pid)
                && let Some(ref ev) = pe.event
                && wakes.try_reserve(1).is_ok()
            {
                wakes.push(ev.clone_ref());
            }
        }
        (notify_count, wakes)
    } else {
        (0u32, Vec::new())
    };

    for ev in &wakes {
        signal_event_ref(ev);
    }

    let copy_out = if !out_buf.is_null() && (out_len as usize) >= NOTIFICATION_HEADER_SIZE {
        let mut hdr = in_hdr;
        hdr.ReplyObjectOrCount = notify_count;
        out_buf.copy_from_slice(hdr.as_bytes())?;
        u32::try_from(NOTIFICATION_HEADER_SIZE).unwrap_or(u32::MAX)
    } else {
        0u32
    };
    return_length.write_opt(copy_out).ok();
    Ok(NtSuccess::SUCCESS)
}

/// Snapshot of a real-time consumer target for per-consumer locked delivery.
struct DeliveryTarget {
    logger_id: u16,
    buf_size_bytes: u32,
    seq: u64,
    delivery: PoolArc<PushLock<bool>>,
    reserve: crate::syscall::capture::DeferredUserRange,
    bitmap: crate::syscall::capture::DeferredUserRange,
    list_head: Option<crate::syscall::capture::DeferredUserRange>,
    buf_cnt: Option<crate::syscall::capture::DeferredUserRange>,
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
    let total_pages = t.reserve.len() / 4096;
    if n_pages == 0 || n_pages > total_pages || total_pages == 0 {
        return;
    }
    let bm_bytes_len = total_pages.div_ceil(32).max(1) * 4;
    let Ok(mut bm) = crate::rt::try_zeroed_bytes(bm_bytes_len) else {
        return;
    };
    if t.bitmap.read_bytes(0, &mut bm).is_err() {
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
    let Some(slot_off) = p0.checked_mul(4096) else {
        return;
    };
    let Some(entry_va) = slot_off
        .checked_add(offset_of!(WMI_BUFFER_HEADER, BufferListEntry))
        .and_then(|off| t.reserve.va_at(off))
    else {
        return;
    };
    let slot_len = n_pages * 4096;
    if t.reserve.commit(slot_off, slot_len).is_err() {
        return;
    }

    let Ok(mut buf) = crate::rt::try_zeroed_bytes(filled) else {
        return;
    };
    let Ok(filled_u32) = u32::try_from(filled) else {
        return;
    };
    let buf_hdr = WMI_BUFFER_HEADER {
        BufferSize: t.buf_size_bytes,
        SavedOffset: filled_u32,
        CurrentOffset: filled_u32 | 0x0001_0000,
        ReferenceCount: 0,
        TimeStamp: qpc.cast_unsigned(),
        SequenceNumber: t.seq,
        BufferListEntry: 0,
        ProcessorIndex: 0,
        LoggerId: t.logger_id,
        State: ETW_BUFFER_STATE_FLUSH,
        Offset: filled_u32,
        BufferFlag: ETW_BUFFER_FLAG_FLUSH_MARKER_NORMAL,
        BufferType: ETW_BUFFER_TYPE_GENERIC,
        Reserved38: [0; 2],
    };
    buf[..WMI_BUFFER_HEADER_SIZE].copy_from_slice(buf_hdr.as_bytes());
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
            if let Some(word_off) = w.checked_mul(4) {
                t.bitmap.atomic_and_u32(word_off, !mask).ok();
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
        let Some(word_off) = w.checked_mul(4) else {
            rollback_bitmap(w);
            return;
        };
        match t.bitmap.atomic_or_u32(word_off, mask) {
            Ok(old) if (old & mask) == 0 => {}
            Ok(old) => {
                // Concurrent user-mode modification claimed at least one page
                // bit; roll back only the bits newly set by this call and any
                // earlier words.
                let newly_set = mask & !old;
                if newly_set != 0 {
                    t.bitmap.atomic_and_u32(word_off, !newly_set).ok();
                }
                rollback_bitmap(w);
                return;
            }
            Err(_) => {
                rollback_bitmap(w);
                return;
            }
        }
    }

    if t.reserve.write_bytes(slot_off, &buf).is_err() {
        rollback_bitmap(last_word + 1);
        return;
    }
    let should_signal = if let Some(ref list_head) = t.list_head {
        match list_head.atomic_push_slist_u64(0, entry_va) {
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
    if let Some(ref buf_cnt) = t.buf_cnt {
        buf_cnt.atomic_inc_u32(0).ok();
    }
    drop(delivery_guard);
    if should_signal && let Some(ref ev) = t.data_ev {
        signal_event_ref(ev);
    }
}

/// Reclaim any ETW consumers, provider registrations, and notification state
/// owned by an exiting process without allocating on the teardown path.
pub(crate) fn on_process_exit(pid: u64) {
    {
        let mut g = TRACE_STATE.lock();
        g.regs.retain(|r| r.pid != pid);
        if g.regs.is_empty() {
            g.regs.shrink_to_fit();
        }
    }
    loop {
        let rem_c = {
            let mut g = TRACE_STATE.lock();
            let item = g
                .consumers
                .iter()
                .position(|c| c.pid == pid)
                .map(|idx| g.consumers.swap_remove(idx));
            if g.consumers.is_empty() {
                g.consumers.shrink_to_fit();
            }
            item
        };
        match rem_c {
            Some(c) => {
                let wake = c.disconnect_event.as_ref().map(ObRef::clone_ref);
                c.drain_and_disconnect();
                drop(c);
                if let Some(ev) = wake {
                    signal_event_ref(&ev);
                }
            }
            None => break,
        }
    }
    loop {
        let rem_p = {
            let mut g = TRACE_STATE.lock();
            let item = g
                .procs
                .iter()
                .position(|p| p.pid == pid)
                .map(|idx| g.procs.swap_remove(idx));
            if g.procs.is_empty() {
                g.procs.shrink_to_fit();
            }
            item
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
) -> NtResult {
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
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            handle_send_notification(in_buf, in_len, out_buf, out_len, return_length)
        }
        ETW_REGISTER_PROC_EVENT => handle_register_proc_event(rq, in_buf, in_len, return_length),
        ETW_GET_MAX_LOGGERS => {
            if out_buf.is_null() || out_len < 4 {
                return_length.write_opt(4u32).ok();
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            out_buf.write::<u32>(u32::try_from(MAX_SESSIONS).unwrap_or(u32::MAX))?;
            return_length.write_opt(4u32).ok();
            Ok(NtSuccess::SUCCESS)
        }
        _ => {
            return_length.write_opt(0u32).ok();
            Ok(NtSuccess::SUCCESS)
        }
    }
}

/// `NtTraceEvent`: emit a user-mode ETW event and deliver it to any real-time
/// consumer attached to a session that has enabled the provider.
pub(crate) fn trace_event<'s>(
    rq: &'s Requestor<'s>,
    trace_handle: Handle,
    flags: u32,
    field_size: u32,
    fields: UserInBuf<'s>,
) -> NtResult {
    if fields.is_null() || field_size == 0 || field_size > 65536 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let raw = fields.capture_all()?;

    // Resolve provider GUID from `ETW_REG_TYPE` handle.
    let mut guid_from_reg = None;
    if !trace_handle.is_null()
        && let Ok(obj) = handle::lookup::<EtwRegObject, handle::NoAccess>(trace_handle, rq)
    {
        let reg_id = obj.reg_id;
        let g = TRACE_STATE.read();
        if let Some(r) = g.regs.iter().find(|r| r.reg_id == reg_id) {
            guid_from_reg = Some(r.guid);
        }
    }

    // `ETW_NT_FLAGS_TRACE_EVENT` (`0x300`): `fields` is a 120-byte (`0x78`) block
    // whose leading `ETW_TRACE_EVENT_INPUT` carries `EventDescriptor`,
    // `ActivityId`, `UserDataCount`, and `UserData`. Gather the user data
    // descriptors and pack into `ETW_EVENT_HEADER` (80 bytes) followed by the
    // concatenated user payload.
    let (provider_guid, event_record, qpc) = if (flags & ETW_NT_FLAGS_TRACE_EVENT)
        == ETW_NT_FLAGS_TRACE_EVENT
        && let Some(ev_in) = ETW_TRACE_EVENT_INPUT::read_from_prefix(&raw)
    {
        let Some(guid) = guid_from_reg else {
            return Ok(NtSuccess::SUCCESS);
        };
        let ud_count = ev_in.UserDataCount as usize;
        let ud_ptr = usize::try_from(ev_in.UserData).unwrap_or(0);
        let mut payload = Vec::new();
        let desc_stride = size_of::<EVENT_DATA_DESCRIPTOR>();
        if ud_count > 0
            && ud_count <= MAX_EVENT_USER_DATA_COUNT
            && ud_ptr != 0
            // SAFETY: `ud_count` and `ud_ptr` come from the single captured
            // `raw` ETW descriptor snapshot.
            && let Ok(descs) = unsafe {
                rq.nested_in_buf(
                    nested_va_ptr(UserVa::from_usize(ud_ptr)),
                    ud_count * desc_stride,
                )
            }
            .capture_bytes(ud_count * desc_stride)
        {
            for chunk in descs.chunks_exact(desc_stride) {
                let Some(desc) = EVENT_DATA_DESCRIPTOR::read_from(chunk) else {
                    continue;
                };
                let d_ptr = usize::try_from(desc.Ptr).unwrap_or(0);
                let d_sz = desc.Size as usize;
                let d_type = desc.Reserved & 0xFF;
                if d_type == EVENT_DATA_DESCRIPTOR_TYPE_NONE
                    && d_ptr != 0
                    && d_sz > 0
                    && payload.len().saturating_add(d_sz) <= MAX_EVENT_PAYLOAD
                    // SAFETY: `d_ptr` and `d_sz` come from the single captured
                    // `descs` snapshot; `UserMode` reads are probed.
                    && let Ok(chunk) = unsafe {
                        rq.nested_in_buf(nested_va_ptr(UserVa::from_usize(d_ptr)), d_sz)
                    }
                    .capture_bytes(d_sz)
                {
                    if payload.try_reserve(chunk.len()).is_err() {
                        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                    }
                    payload.extend_from_slice(&chunk);
                }
            }
        }
        let unaligned = EVENT_HEADER_SIZE + payload.len();
        let aligned = (unaligned + 7) & !7;
        let mut rec = crate::rt::try_zeroed_bytes(aligned)?;
        let unaligned_u16 = u16::try_from(unaligned).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let tid = u32::try_from(crate::process::process::current_tid()).unwrap_or(0);
        let pid = u32::try_from(crate::process::process::current_pid()).unwrap_or(0);
        let qpc = crate::kcore::time::performance_counter();
        let ev_hdr = ETW_EVENT_HEADER {
            Size: unaligned_u16,
            HeaderType: ETW_EVENT_HEADER_TYPE_FULL,
            MarkerFlags: ETW_MARKER_FLAGS,
            FlagsAndProperty: 0,
            ThreadId: tid,
            ProcessId: pid,
            TimeStamp: qpc.cast_unsigned(),
            ProviderId: guid,
            EventDescriptor: ev_in.EventDescriptor,
            ProcessorTime: 0,
            ActivityId: ev_in.ActivityId,
        };
        rec[..EVENT_HEADER_SIZE].copy_from_slice(ev_hdr.as_bytes());
        rec[EVENT_HEADER_SIZE..EVENT_HEADER_SIZE + payload.len()].copy_from_slice(&payload);
        (guid, rec, qpc)
    } else {
        return Ok(NtSuccess::SUCCESS);
    };

    let targets: Vec<DeliveryTarget> = {
        let mut g = TRACE_STATE.lock();
        let mut enabled_loggers = Vec::new();
        for e in &g.enables {
            if e.guid == provider_guid && e.is_enabled != 0 {
                if enabled_loggers.try_reserve(1).is_err() {
                    return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                }
                enabled_loggers.push(e.logger_id);
            }
        }
        if enabled_loggers.is_empty() {
            return Ok(NtSuccess::SUCCESS);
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
                    if out.try_reserve(1).is_err() {
                        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                    }
                    c.seq = c.seq.wrapping_add(1);
                    out.push(DeliveryTarget {
                        logger_id: lid,
                        buf_size_bytes: buf_sz,
                        seq: c.seq,
                        delivery: c.delivery.clone(),
                        reserve: c.reserve.clone(),
                        bitmap: c.bitmap.clone(),
                        list_head: c.buffer_list_head.clone(),
                        buf_cnt: c.buffer_count.clone(),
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
    Ok(NtSuccess::SUCCESS)
}

#[allow(dead_code)]
/// Verify per-consumer delivery isolation: holding one consumer's delivery
/// lock does not block `TRACE_STATE`, and a disconnected consumer skips
/// cross-process memory delivery cleanly.
pub(crate) fn per_consumer_delivery_test() -> Result<(), &'static str> {
    let Ok(d1) = PoolArc::try_new(
        TAG_ETW_DELIVERY,
        PushLock::ranked(crate::executive::pushlock::PassiveRank::EtwDelivery, false),
    ) else {
        return Err("failed to allocate delivery lock 1");
    };
    let Ok(d2) = PoolArc::try_new(
        TAG_ETW_DELIVERY,
        PushLock::ranked(crate::executive::pushlock::PassiveRank::EtwDelivery, false),
    ) else {
        return Err("failed to allocate delivery lock 2");
    };
    if PoolArc::ptr_eq(&d1, &d2) {
        return Err("per-consumer delivery gates aliased");
    }
    {
        let mut g1 = d1.lock();
        // `TRACE_STATE` remains independently acquirable while a consumer delivers.
        let _state = TRACE_STATE.read();
        *g1 = true;
    }
    let Some(cp) = crate::process::process::CurrentProcess::get() else {
        return Err("failed to obtain CurrentProcess");
    };
    let Ok(reserve) =
        crate::syscall::capture::DeferredUserRange::new(UserVa::from_u64(0x10000), 4096, 4096, &cp)
    else {
        return Err("failed to construct reserve DeferredUserRange");
    };
    let Ok(bitmap) =
        crate::syscall::capture::DeferredUserRange::new(UserVa::from_u64(0x20000), 4, 4, &cp)
    else {
        return Err("failed to construct bitmap DeferredUserRange");
    };
    // With `*d1 == true` (disconnected), `deliver_to_consumer` must bail
    // before touching any user VA.
    let target = DeliveryTarget {
        logger_id: 1,
        buf_size_bytes: 4096,
        seq: 1,
        delivery: d1,
        reserve,
        bitmap,
        list_head: None,
        buf_cnt: None,
        data_ev: None,
    };
    deliver_to_consumer(&target, &[0u8; 16], 0);
    Ok(())
}
