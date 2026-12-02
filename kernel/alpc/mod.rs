//! Kernel Advanced Local Procedure Call (ALPC) and legacy LPC subsystem.
//!
//! Backs `ALPC_PORT_TYPE` ("ALPC Port") objects on top of [`nk_alpc::Engine`],
//! integrates with `kernel/io/completion.rs` for `ntdll!TpAllocAlpcCompletion`
//! (`AlpcAssociateCompletionPortInformation`), and provides all 23 `NtAlpc*`
//! and 6 legacy `Nt*Port` system services (plus the 15 `ZwAlpc*` kernel
//! exports used by `msrpc.sys`).

#![allow(non_snake_case)]

use crate::ex::pushlock::PushLock;
use crate::io::completion;
use crate::ke::wait;
use crate::mm::view;
use crate::ob::object::ObRef;
use crate::ob::{self, handle, object};
use crate::ps;
use crate::svc::capture;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::size_of;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_alpc::{
    AlpcError, Engine, HandleTransfer, Message, MessageId, PortId, ReplyOutcome, ViewTransfer, Wake,
};
use nk_ntabi::alpc::*;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ke::{DISPATCHER_HEADER, KEVENT};
use nk_ntabi::ob::{OBJ_INHERIT, OBJ_OPENIF, OBJ_PERMANENT, OBJECT_ATTRIBUTES};
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::*;
use nk_ntabi::user::CLIENT_ID;
use nk_ob::handles::Attributes;

const PAGE_READWRITE: u32 = 0x04;
const SECTION_MAP_WRITE: u32 = 0x0002;
const SECTION_MAP_READ: u32 = 0x0004;
const MAX_ALPC_SECTION_SIZE: usize = 64 * 1024 * 1024;
const MAX_INLINE_MSG: usize = 65536;
/// Maximum un-replied datagram sender records retained per port.
const MAX_PORT_DATAGRAM_SENDERS: usize = 1024;
/// Maximum outstanding request-reply sender records retained per port so
/// abandoned or never-replied requests cannot grow memory or leak tokens
/// without bound.
const MAX_PORT_REQUEST_SENDERS: usize = 1024;
/// Maximum outstanding resource reserves allowed per port.
const MAX_ALPC_RESERVES: usize = 1024;

/// Heap-allocated `KEVENT` owned via [`Arc`] so synchronous reply/connect
/// waiters can never suffer a use-after-free on timeout races.
struct WaiterEvent {
    ev: UnsafeCell<KEVENT>,
}

// SAFETY: `KEVENT` synchronization is mediated by the kernel dispatcher lock.
unsafe impl Sync for WaiterEvent {}
// SAFETY: `KEVENT` can be signaled from any thread.
unsafe impl Send for WaiterEvent {}

impl WaiterEvent {
    fn new() -> Arc<Self> {
        // SAFETY: `KEVENT` is a POD struct initialized immediately below.
        let ev = unsafe { core::mem::zeroed() };
        let w = Arc::new(Self {
            ev: UnsafeCell::new(ev),
        });
        // SAFETY: freshly initialized notification event before sharing.
        unsafe {
            wait::KeInitializeEvent(w.ev.get(), 0 /* NotificationEvent */, 0)
        };
        w
    }

    fn token(this: &Arc<Self>) -> usize {
        Arc::as_ptr(this).addr()
    }

    fn signal(&self) {
        // SAFETY: `self.ev` is a live `KEVENT`.
        unsafe { wait::KeSetEvent(self.ev.get(), 0, 0) };
    }

    fn wait_until(&self, timeout: Option<i64>, alertable: bool, mode: i8) -> NTSTATUS {
        let deadline = timeout.map(|due| {
            if due == 0 {
                0
            } else {
                nk_ke::wait::deadline(due, crate::ke::time::system_time())
            }
        });
        // SAFETY: `self.ev` is kept alive by the caller's `Arc`.
        unsafe {
            wait::wait_as(
                Some(self.ev.get().cast::<DISPATCHER_HEADER>()),
                deadline,
                mode,
                alertable,
            ) as NTSTATUS
        }
    }
}

/// Body of an `ALPC_PORT_TYPE` ("ALPC Port") object.
#[repr(C)]
pub struct AlpcPort {
    /// Signaled whenever the port's inbox is non-empty (`NotificationEvent`).
    /// Must remain the first field so `NtWaitForSingleObject` can wait on it.
    ready: KEVENT,
    id: PortId,
    /// Optional referenced `IO_COMPLETION_TYPE` body pointer (`0` if none).
    iocp_ref: AtomicUsize,
    /// Optional referenced `CALLBACK_TYPE` body pointer (`0` if none;
    /// `AlpcRegisterCallbackInformation`, kernel-mode only).
    callback_ref: AtomicUsize,
    owner_pid: usize,
}

/// Thread-safe owned reference to a kernel object stored inside `AlpcState`.
struct SendRef(usize);

impl SendRef {
    fn from_obref(r: ObRef) -> Self {
        Self(r.into_raw().expose_provenance())
    }

    fn body(&self) -> *mut u8 {
        core::ptr::with_exposed_provenance_mut(self.0)
    }
}

impl Drop for SendRef {
    fn drop(&mut self) {
        if self.0 != 0 {
            let ptr = self.body();
            // SAFETY: `SendRef` owns one reference from `ObRef::into_raw`.
            unsafe { object::dereference(ptr) };
        }
    }
}

struct AlpcSection {
    id: u64,
    port_id: PortId,
    section: SendRef,
    offset: u64,
    size: usize,
    writable: bool,
    remote_view_base: u64,
}

struct SecCtx {
    handle: usize,
    port_id: PortId,
    token: Option<SendRef>,
    impersonation_level: u32,
}

struct CapturedSendAttrs {
    view: Option<ViewTransfer>,
    handle: Option<HandleTransfer>,
    extra_handles: Vec<HandleTransfer>,
    msg_ctx: usize,
    sec_override: Option<(Option<ObRef>, u32)>,
}

/// Authenticated sender identity snapshotted at **send** time on the sending
/// thread (preventing PID/TID reuse hazards and capturing impersonated tokens,
/// `SEC-8`).
struct CapturedSender {
    dest_port: PortId,
    token: Option<SendRef>,
    process: Option<SendRef>,
    thread: Option<SendRef>,
}

/// Snapshot the sending thread's effective token, `EPROCESS`, and `ETHREAD`
/// right when a message is sent (outside `STATE` and `DELIVERED_SENDERS`).
fn capture_current_sender(dest_port: PortId) -> CapturedSender {
    let cur_thread = crate::ke::thread::current();
    let cur_proc = ps::process::PsGetCurrentProcess();
    let token = if !cur_thread.is_null() && !cur_proc.is_null() {
        let mut subject =
            core::mem::MaybeUninit::<nk_ntabi::se::SECURITY_SUBJECT_CONTEXT>::zeroed();
        // SAFETY: current thread and process are live.
        unsafe {
            crate::se::token::SeCaptureSubjectContext(subject.as_mut_ptr());
            let client = (*subject.as_ptr()).ClientToken;
            let primary = (*subject.as_ptr()).PrimaryToken;
            let eff = if !client.is_null() { client } else { primary };
            let held = (!eff.is_null()).then(|| SendRef::from_obref(ObRef::new(eff.cast())));
            crate::se::token::SeReleaseSubjectContext(subject.as_mut_ptr());
            held
        }
    } else {
        None
    };
    let process = (!cur_proc.is_null())
        // SAFETY: current process is live for the duration of this call.
        .then(|| SendRef::from_obref(unsafe { ObRef::new(cur_proc.cast()) }));
    let thread = (!cur_thread.is_null())
        // SAFETY: current thread is live for the duration of this call.
        .then(|| SendRef::from_obref(unsafe { ObRef::new(cur_thread.cast()) }));
    CapturedSender {
        dest_port,
        token,
        process,
        thread,
    }
}

/// Handle opened in the receiver's handle table from an ALPC handle attribute,
/// cached on [`DeliveredSender`] for `NtAlpcQueryInformationMessage(AlpcMessageHandleInformation)`.
#[derive(Clone, Copy)]
struct DeliveredHandle {
    handle: u64,
    object_type: u32,
    granted_access: u32,
}

/// Authenticated sender metadata recorded strictly on message delivery to
/// `receiving_port` (never trusted from caller-supplied `ClientId`).
struct DeliveredSender {
    receiving_port: PortId,
    #[allow(dead_code)]
    pid: usize,
    #[allow(dead_code)]
    tid: usize,
    impersonation_level: u32,
    expects_reply: bool,
    sender_token: Option<SendRef>,
    sender_process: Option<SendRef>,
    sender_thread: Option<SendRef>,
    handles: Vec<DeliveredHandle>,
}

/// Snapshot returned from [`lookup_delivered_sender`] outside locks.
struct SenderSnapshot {
    impersonation_level: u32,
    sender_token: Option<ObRef>,
    sender_process: Option<ObRef>,
    sender_thread: Option<ObRef>,
    handles: Vec<DeliveredHandle>,
}

/// Per-port FIFO queues tracking live datagram and request sender records so
/// per-port eviction and port-deletion cleanup run in amortized O(1) without
/// scanning the global sender table.
#[derive(Default)]
struct PortSenderQueues {
    dgrams: VecDeque<u32>,
    dgram_live: usize,
    requests: VecDeque<u32>,
    request_live: usize,
}

struct DeliveredSenderTable {
    entries: BTreeMap<u32, DeliveredSender>,
    ports: BTreeMap<PortId, PortSenderQueues>,
}

impl DeliveredSenderTable {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            ports: BTreeMap::new(),
        }
    }

    fn remove_entry(&mut self, msg_id: u32) -> Option<DeliveredSender> {
        let removed = self.entries.remove(&msg_id)?;
        if let Some(q) = self.ports.get_mut(&removed.receiving_port) {
            if removed.expects_reply {
                q.request_live = q.request_live.saturating_sub(1);
            } else {
                q.dgram_live = q.dgram_live.saturating_sub(1);
            }
            if q.dgram_live == 0 && q.request_live == 0 {
                self.ports.remove(&removed.receiving_port);
            }
        }
        if self.entries.is_empty() {
            self.entries.clear();
        }
        if self.ports.is_empty() {
            self.ports.clear();
        }
        Some(removed)
    }
}

/// Per-message authenticated sender table, stored outside [`STATE`] so sender
/// metadata queries and token captures do not contend with message routing.
static DELIVERED_SENDERS: PushLock<DeliveredSenderTable> = PushLock::ranked(
    crate::ex::pushlock::PassiveRank::AlpcDelivered,
    DeliveredSenderTable::new(),
);

/// Record an authenticated delivered message in [`DELIVERED_SENDERS`], using
/// the sender identity captured at send time (`SEC-8`).
fn record_delivered_sender(
    receiving_port: PortId,
    msg_id: u32,
    pid: usize,
    tid: usize,
    impersonation_level: u32,
    expects_reply: bool,
    captured: Option<CapturedSender>,
) {
    if msg_id == 0 || pid == 0 {
        drop(captured);
        return;
    }
    let (sender_token, sender_process, sender_thread) = match captured {
        Some(c) => (c.token, c.process, c.thread),
        None => (None, None, None),
    };
    let evicted = {
        let mut tbl = DELIVERED_SENDERS.lock();
        let mut old_senders = Vec::new();
        if let Some(prev) = tbl.remove_entry(msg_id) {
            old_senders.push(prev);
        }
        let (cap, over) = {
            let q = tbl.ports.entry(receiving_port).or_default();
            let live = if expects_reply {
                q.request_live
            } else {
                q.dgram_live
            };
            let cap = if expects_reply {
                MAX_PORT_REQUEST_SENDERS
            } else {
                MAX_PORT_DATAGRAM_SENDERS
            };
            (cap, live >= cap)
        };
        if over {
            loop {
                let oldest = tbl.ports.get_mut(&receiving_port).and_then(|q| {
                    if expects_reply {
                        q.requests.pop_front()
                    } else {
                        q.dgrams.pop_front()
                    }
                });
                let Some(oldest_id) = oldest else {
                    break;
                };
                if let Some(removed) = tbl.remove_entry(oldest_id) {
                    old_senders.push(removed);
                    let live = tbl.ports.get(&receiving_port).map_or(0, |q| {
                        if expects_reply {
                            q.request_live
                        } else {
                            q.dgram_live
                        }
                    });
                    if live < cap {
                        break;
                    }
                }
            }
        }
        tbl.entries.insert(
            msg_id,
            DeliveredSender {
                receiving_port,
                pid,
                tid,
                impersonation_level,
                expects_reply,
                sender_token,
                sender_process,
                sender_thread,
                handles: Vec::new(),
            },
        );
        let q = tbl.ports.entry(receiving_port).or_default();
        if expects_reply {
            q.requests.push_back(msg_id);
            q.request_live += 1;
        } else {
            q.dgrams.push_back(msg_id);
            q.dgram_live += 1;
        }
        old_senders
    };
    drop(evicted);
}

/// Number of live entries currently in [`DELIVERED_SENDERS`] (for selftest
/// leak checks).
#[cfg(feature = "selftest")]
#[allow(dead_code, reason = "used by user-hardening selftest")]
pub fn delivered_sender_count() -> usize {
    DELIVERED_SENDERS.read().entries.len()
}

/// Remove a single message's sender record (after reply, abandonment, or
/// cancellation) and drop its token reference outside any ALPC lock.
fn remove_delivered_sender(msg_id: u32) {
    if msg_id == 0 {
        return;
    }
    let removed = DELIVERED_SENDERS.lock().remove_entry(msg_id);
    drop(removed);
}

/// Release a delivered non-reply-expecting message (such as a received
/// `LPC_REPLY` carrying handle or view attributes) when the receiver passes it
/// back to `NtAlpcSendWaitReceivePort` to dispose of its kernel context. Never
/// holds `DELIVERED_SENDERS` and `STATE` simultaneously.
fn release_delivered_reply(caller_port: PortId, msg_id: u32) -> bool {
    if msg_id == 0 {
        return false;
    }
    let recv_port = DELIVERED_SENDERS
        .read()
        .entries
        .get(&msg_id)
        .and_then(|d| (!d.expects_reply).then_some(d.receiving_port));
    let Some(recv_port) = recv_port else {
        return false;
    };
    let same_group =
        recv_port == caller_port || STATE.read().engine.can_use_section(caller_port, recv_port);
    if !same_group {
        return false;
    }
    let removed = {
        let mut tbl = DELIVERED_SENDERS.lock();
        if tbl
            .entries
            .get(&msg_id)
            .is_some_and(|d| !d.expects_reply && d.receiving_port == recv_port)
        {
            tbl.remove_entry(msg_id)
        } else {
            None
        }
    };
    let ok = removed.is_some();
    drop(removed);
    ok
}

/// Remove a sender record on a failed reply only if `msg_id` belongs to
/// `caller_port`'s server group (never holding `DELIVERED_SENDERS` and `STATE`
/// simultaneously, and never letting an unrelated port evict another server's
/// sender record).
fn remove_delivered_sender_if_owned(caller_port: PortId, msg_id: u32) {
    if msg_id == 0 {
        return;
    }
    let recv_port = DELIVERED_SENDERS
        .read()
        .entries
        .get(&msg_id)
        .map(|d| d.receiving_port);
    let Some(recv_port) = recv_port else {
        return;
    };
    if STATE
        .read()
        .engine
        .same_server_group(caller_port, recv_port)
    {
        let removed = {
            let mut tbl = DELIVERED_SENDERS.lock();
            if tbl
                .entries
                .get(&msg_id)
                .is_some_and(|d| d.receiving_port == recv_port)
            {
                tbl.remove_entry(msg_id)
            } else {
                None
            }
        };
        drop(removed);
    }
}

/// Remove all sender records bound to `port_id` on port deletion.
fn purge_port_delivered_senders(port_id: PortId) {
    let mut dropped = Vec::new();
    {
        let mut tbl = DELIVERED_SENDERS.lock();
        if let Some(q) = tbl.ports.remove(&port_id) {
            for k in q.dgrams.into_iter().chain(q.requests) {
                if let Some(v) = tbl.entries.remove(&k) {
                    dropped.push(v);
                }
            }
        }
        if tbl.entries.is_empty() {
            tbl.entries.clear();
        }
        if tbl.ports.is_empty() {
            tbl.ports.clear();
        }
    }
    drop(dropped);
}

/// Look up an authenticated sender record for `msg_id` visible to `caller_port`.
/// Never holds `DELIVERED_SENDERS` and `STATE` simultaneously.
fn lookup_delivered_sender(caller_port: PortId, msg_id: u32) -> Option<SenderSnapshot> {
    if msg_id == 0 {
        return None;
    }
    let (recv_port, snap) = {
        let tbl = DELIVERED_SENDERS.read();
        let d = tbl.entries.get(&msg_id)?;
        let tok = d.sender_token.as_ref().map(|sr| {
            // SAFETY: `sr` holds a live reference while `DELIVERED_SENDERS` is read-locked.
            unsafe { ObRef::new(sr.body()) }
        });
        let proc_ref = d.sender_process.as_ref().map(|sr| {
            // SAFETY: `sr` holds a live reference while `DELIVERED_SENDERS` is read-locked.
            unsafe { ObRef::new(sr.body()) }
        });
        let thr_ref = d.sender_thread.as_ref().map(|sr| {
            // SAFETY: `sr` holds a live reference while `DELIVERED_SENDERS` is read-locked.
            unsafe { ObRef::new(sr.body()) }
        });
        (
            d.receiving_port,
            SenderSnapshot {
                impersonation_level: d.impersonation_level,
                sender_token: tok,
                sender_process: proc_ref,
                sender_thread: thr_ref,
                handles: d.handles.clone(),
            },
        )
    };
    STATE
        .read()
        .engine
        .same_server_group(caller_port, recv_port)
        .then_some(snap)
}

/// Record receiver-opened handles on a delivered message for subsequent
/// `NtAlpcQueryInformationMessage(AlpcMessageHandleInformation)` queries.
fn attach_delivered_handles(msg_id: u32, handles: Vec<DeliveredHandle>) {
    if msg_id == 0 || handles.is_empty() {
        return;
    }
    let mut tbl = DELIVERED_SENDERS.lock();
    if let Some(entry) = tbl.entries.get_mut(&msg_id) {
        entry.handles = handles;
    }
}

/// Map an NK kernel [`object::ObjectType`] to its Windows ALPC `ObjectTypeCode`.
fn alpc_object_type_code(ty: *const object::ObjectType) -> u32 {
    if core::ptr::eq(ty, &raw const object::FILE_TYPE) {
        0x0001
    } else if core::ptr::eq(ty, &raw const object::THREAD_TYPE) {
        0x0004
    } else if core::ptr::eq(ty, &raw const object::SEMAPHORE_TYPE) {
        0x0008
    } else if core::ptr::eq(ty, &raw const object::EVENT_TYPE) {
        0x0010
    } else if core::ptr::eq(ty, &raw const object::PROCESS_TYPE) {
        0x0020
    } else if core::ptr::eq(ty, &raw const object::MUTANT_TYPE) {
        0x0040
    } else if core::ptr::eq(ty, &raw const object::SECTION_TYPE) {
        0x0080
    } else if core::ptr::eq(ty, &raw const object::KEY_TYPE) {
        0x0100
    } else if core::ptr::eq(ty, &raw const object::TOKEN_TYPE) {
        0x0200
    } else if core::ptr::eq(ty, &raw const object::JOB_TYPE) {
        0x0800
    } else {
        0
    }
}

/// Release a slice/vec of unconsumed `HandleTransfer`s.
fn release_handle_transfers(handles: Vec<HandleTransfer>) {
    for ht in handles {
        release_handle_transfer(ht);
    }
}

/// Release the kernel object reference carried by an unconsumed `HandleTransfer`.
fn release_handle_transfer(ht: HandleTransfer) {
    if ht.object_body != 0 {
        let body = core::ptr::with_exposed_provenance_mut::<u8>(ht.object_body);
        // SAFETY: `HandleTransfer::object_body` owns one reference from `capture_send_attrs`.
        unsafe { object::dereference(body) };
    }
}

struct AlpcState {
    engine: Engine,
    /// Live `(PortId, *mut AlpcPort)` table. Entries exist until `deleted()`.
    ports: Vec<(PortId, usize)>,
    /// Live waiter events keyed by `WaiterEvent::token`.
    waiters: Vec<(usize, Arc<WaiterEvent>)>,
    /// Port sections (`NtAlpcCreatePortSection`).
    sections: Vec<AlpcSection>,
    next_section_id: u64,
    /// Resource reserves (`NtAlpcCreateResourceReserve`).
    reserves: Vec<(usize, PortId, usize)>,
    next_reserve_id: usize,
    /// Security contexts (`NtAlpcCreateSecurityContext`).
    sec_ctxs: Vec<SecCtx>,
    next_sec_id: usize,
    /// Per-thread terminate notification ports (`NtRegisterThreadTerminatePort`).
    terminate_ports: Vec<(usize, PortId)>,
    /// System default hard-error port (`NtSetDefaultHardErrorPort`).
    hard_error_port: Option<PortId>,
    /// Send-time captured sender identities for in-flight messages (`SEC-8`).
    pending_senders: BTreeMap<u32, CapturedSender>,
}

impl AlpcState {
    const fn new() -> Self {
        Self {
            engine: Engine::new(),
            ports: Vec::new(),
            waiters: Vec::new(),
            sections: Vec::new(),
            next_section_id: 1,
            reserves: Vec::new(),
            next_reserve_id: 1,
            sec_ctxs: Vec::new(),
            next_sec_id: 1,
            terminate_ports: Vec::new(),
            hard_error_port: None,
            pending_senders: BTreeMap::new(),
        }
    }

    fn take_pending_sender(&mut self, msg_id: u32) -> Option<CapturedSender> {
        let out = self.pending_senders.remove(&msg_id);
        if self.pending_senders.is_empty() {
            self.pending_senders.clear();
        }
        out
    }

    fn stage_pending_sender(
        &mut self,
        msg_id: u32,
        sender: CapturedSender,
    ) -> Option<CapturedSender> {
        if msg_id == 0 {
            return Some(sender);
        }
        self.pending_senders.insert(msg_id, sender)
    }

    fn port_body(&self, id: PortId) -> Option<*mut AlpcPort> {
        self.ports
            .iter()
            .find(|&&(pid, _)| pid == id)
            .map(|&(_, ptr)| core::ptr::with_exposed_provenance_mut(ptr))
    }
}

/// Global ALPC state lock. Never held across dispatcher waits, `KeSetEvent`,
/// `io::completion::post`, `ob::insert_named`, or `mm::view` calls
/// (see `doc/LOCKING.md`).
static STATE: PushLock<AlpcState> = PushLock::ranked(
    crate::ex::pushlock::PassiveRank::AlpcState,
    AlpcState::new(),
);

fn alpc_err(e: AlpcError) -> NTSTATUS {
    match e {
        AlpcError::InvalidPort => STATUS_INVALID_PORT_HANDLE,
        AlpcError::Disconnected => STATUS_PORT_DISCONNECTED,
        AlpcError::MessageTooLong => STATUS_PORT_MESSAGE_TOO_LONG,
        AlpcError::ReplyMismatch => STATUS_REPLY_MESSAGE_MISMATCH,
        AlpcError::NotFound => STATUS_NOT_FOUND,
        AlpcError::NoMemory | AlpcError::QuotaExceeded => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// Prepared wake notifications with live object references safe to fire after
/// dropping `STATE`.
struct ReadyWake {
    port: Option<ObRef>,
    iocp: Option<(ObRef, usize)>,
    callback: Option<(ObRef, usize)>,
    waiter: Option<Arc<WaiterEvent>>,
}

impl ReadyWake {
    fn prepare(st: &mut AlpcState, wake: Wake) -> Self {
        let port = wake.port.and_then(|pid| {
            let ptr = st.port_body(pid)?;
            // SAFETY: `ptr` is live while `STATE` is held (removed in `deleted`).
            unsafe { ObRef::try_new(ptr.cast()) }
        });
        let iocp = wake.iocp.and_then(|(body, key)| {
            if body == 0 {
                return None;
            }
            let ptr = core::ptr::with_exposed_provenance_mut::<u8>(body);
            // SAFETY: `iocp_ref` on the port keeps `ptr` referenced while under `STATE`.
            unsafe { Some((ObRef::new(ptr), key)) }
        });
        let callback = wake.callback.and_then(|(body, ctx)| {
            if body == 0 {
                return None;
            }
            let ptr = core::ptr::with_exposed_provenance_mut::<u8>(body);
            // SAFETY: `callback_ref` on the port keeps `ptr` referenced while under `STATE`.
            unsafe { Some((ObRef::new(ptr), ctx)) }
        });
        let waiter = wake.waiter_token.and_then(|tok| {
            st.waiters
                .iter()
                .find(|(t, _)| *t == tok)
                .map(|(_, ev)| ev.clone())
        });
        Self {
            port,
            iocp,
            callback,
            waiter,
        }
    }

    fn fire(self) {
        if let Some(port) = self.port {
            let p = port.body().cast::<AlpcPort>();
            // SAFETY: `port` keeps the `AlpcPort` alive.
            unsafe { wait::KeSetEvent(&raw mut (*p).ready, 0, 0) };
        }
        if let Some((iocp, key)) = self.iocp {
            // SAFETY: `iocp` keeps the `IO_COMPLETION_TYPE` object alive.
            let _ = unsafe { completion::post(iocp.body(), key, 0, STATUS_SUCCESS, 0) };
        }
        if let Some((cb, ctx)) = self.callback {
            // SAFETY: `cb` keeps the `CALLBACK_TYPE` object alive; `STATE` is dropped.
            unsafe {
                crate::ex::callback::ExNotifyCallback(
                    cb.body().cast(),
                    core::ptr::with_exposed_provenance_mut(ctx),
                    core::ptr::null_mut(),
                );
            }
        }
        if let Some(ev) = self.waiter {
            ev.signal();
        }
    }
}

/// Allocate and initialize an `ALPC_PORT_TYPE` object body bound to `port_id`.
fn alloc_port_object(port_id: PortId, leaf_name: Option<&[u16]>) -> Result<ObRef, NTSTATUS> {
    let body = match leaf_name {
        Some(n) if !n.is_empty() => {
            object::create_named(&object::ALPC_PORT_TYPE, size_of::<AlpcPort>(), n)
        }
        _ => object::create(&object::ALPC_PORT_TYPE, size_of::<AlpcPort>()),
    }
    .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;

    let p = body.cast::<AlpcPort>();
    let pid = ps::process::PsGetCurrentProcessId() as usize;
    // SAFETY: `body` is freshly allocated storage of `size_of::<AlpcPort>()`.
    unsafe {
        wait::KeInitializeEvent(&raw mut (*p).ready, 0 /* NotificationEvent */, 0);
        (&raw mut (*p).id).write(port_id);
        (&raw mut (*p).iocp_ref).write(AtomicUsize::new(0));
        (&raw mut (*p).callback_ref).write(AtomicUsize::new(0));
        (&raw mut (*p).owner_pid).write(pid);
        // Assign default SD from the creator's effective token (`ARCH-4` / `SEC-2`).
        let _ = crate::se::assign_default_sd(body, false);
    }
    // SAFETY: `body` has 1 creator reference which `ObRef::adopt` takes over.
    Ok(unsafe { ObRef::adopt(body) })
}

/// Register `ALPC_PORT_TYPE`'s delete procedure with the object manager.
pub fn register_object_types() {
    object::ALPC_PORT_TYPE.register_procedures(object::TypeProcedures {
        delete: Some(deleted),
        ..Default::default()
    });
}

/// `ALPC_PORT_TYPE` delete procedure: disconnect the port, drop any associated
/// IOCP reference, and remove it from the engine.
///
/// # Safety
/// `body` is a live `AlpcPort` with zero remaining references.
pub unsafe extern "C" fn deleted(body: *mut c_void) {
    let p = body.cast::<AlpcPort>();
    // SAFETY: exclusive access during object deletion.
    let (id, iocp_ptr, cb_ptr) = unsafe {
        (
            (*p).id,
            (*p).iocp_ref.swap(0, Ordering::AcqRel),
            (*p).callback_ref.swap(0, Ordering::AcqRel),
        )
    };

    let (ready_wakes, dropped_handles, dropped_pending, dropped_sections, dropped_sec_ctxs) = {
        let mut st = STATE.lock();
        st.ports.retain(|&(pid, _)| pid != id);
        if st.ports.is_empty() {
            st.ports.shrink_to_fit();
        } else if st.ports.capacity() > 4 && st.ports.len() * 2 <= st.ports.capacity() {
            let target = st.ports.len().max(4);
            st.ports.shrink_to(target);
        }
        let mut dropped_sections = Vec::new();
        let mut i = 0;
        while i < st.sections.len() {
            if st.sections[i].port_id == id {
                dropped_sections.push(st.sections.swap_remove(i));
            } else {
                i += 1;
            }
        }
        if st.sections.is_empty() {
            st.sections.shrink_to_fit();
        }
        st.reserves.retain(|r| r.1 != id);
        if st.reserves.is_empty() {
            st.reserves.shrink_to_fit();
        }
        let mut dropped_sec_ctxs = Vec::new();
        let mut j = 0;
        while j < st.sec_ctxs.len() {
            if st.sec_ctxs[j].port_id == id {
                dropped_sec_ctxs.push(st.sec_ctxs.swap_remove(j));
            } else {
                j += 1;
            }
        }
        if st.sec_ctxs.is_empty() {
            st.sec_ctxs.shrink_to_fit();
        }
        st.terminate_ports.retain(|&(_, pid)| pid != id);
        if st.terminate_ports.is_empty() {
            st.terminate_ports.shrink_to_fit();
        }
        if st.hard_error_port == Some(id) {
            st.hard_error_port = None;
        }
        if st.waiters.is_empty() {
            st.waiters.shrink_to_fit();
        }
        let drop_keys: Vec<u32> = st
            .pending_senders
            .iter()
            .filter(|(_, v)| v.dest_port == id)
            .map(|(&k, _)| k)
            .collect();
        let mut dropped_pending = Vec::new();
        for k in drop_keys {
            if let Some(v) = st.pending_senders.remove(&k) {
                dropped_pending.push(v);
            }
        }
        if st.pending_senders.is_empty() {
            st.pending_senders.clear();
        }
        let (wakes, dropped) = st.engine.remove_port(id);
        let ready = wakes
            .into_iter()
            .map(|w| ReadyWake::prepare(&mut st, w))
            .collect::<Vec<_>>();
        (
            ready,
            dropped,
            dropped_pending,
            dropped_sections,
            dropped_sec_ctxs,
        )
    };
    drop(dropped_sections);
    drop(dropped_sec_ctxs);
    drop(dropped_pending);
    purge_port_delivered_senders(id);
    for ht in dropped_handles {
        release_handle_transfer(ht);
    }
    for rw in ready_wakes {
        rw.fire();
    }
    if iocp_ptr != 0 {
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(iocp_ptr);
        // SAFETY: `iocp_ref` held one reference to the `IO_COMPLETION_TYPE` object.
        unsafe { object::dereference(ptr) };
    }
    if cb_ptr != 0 {
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(cb_ptr);
        // SAFETY: `callback_ref` held one reference to the `CALLBACK_TYPE` object.
        unsafe { object::dereference(ptr) };
    }
}

fn current_ids() -> (usize, usize) {
    (
        ps::process::PsGetCurrentProcessId() as usize,
        ps::process::PsGetCurrentThreadId() as usize,
    )
}

fn ref_port(port_handle: *mut c_void, mode: i8) -> Result<(ObRef, PortId), NTSTATUS> {
    let (held, _) = handle::reference_for(
        port_handle as u64,
        Some(&raw const object::ALPC_PORT_TYPE),
        0,
        capture::handle_mode(mode),
    )?;
    // SAFETY: `held` is a live `AlpcPort`.
    let id = unsafe { (*held.body().cast::<AlpcPort>()).id };
    Ok((held, id))
}

const PORT_CONNECT: u32 = 0x0001;
const PORT_ALL_ACCESS: u32 = 0x001F_0001;

fn open_port_handle(body: *mut u8, granted: u32, attrs: u32, mode: i8) -> Result<u64, NTSTATUS> {
    let kernel_handle = handle::is_kernel_handle_open(mode, attrs);
    // SAFETY: caller keeps `body` alive across handle creation.
    unsafe {
        handle::open_with(
            body,
            granted,
            Attributes {
                inherit: (attrs & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    }
}

/// Capture an incoming `PORT_MESSAGE` + payload bytes from caller memory.
///
/// # Safety
/// `msg_ptr` satisfies `mode` (`PreviousMode`).
unsafe fn capture_port_message(
    msg_ptr: *const PORT_MESSAGE,
    mode: i8,
) -> Result<(PORT_MESSAGE, Vec<u8>), NTSTATUS> {
    // SAFETY: per the contract.
    let hdr = unsafe { capture::read(msg_ptr, mode) }?;
    let data_len = usize::from(hdr.DataLength);
    let total_len = usize::from(hdr.TotalLength);
    if total_len < size_of::<PORT_MESSAGE>() || data_len > MAX_INLINE_MSG {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let payload = if data_len > 0 {
        // SAFETY: payload immediately follows `PORT_MESSAGE`.
        let payload_ptr = unsafe { msg_ptr.cast::<u8>().add(size_of::<PORT_MESSAGE>()) };
        // SAFETY: per the contract.
        unsafe { capture::capture_bytes(payload_ptr, data_len, mode) }?
    } else {
        Vec::new()
    };
    Ok((hdr, payload))
}

/// Write a `PORT_MESSAGE` + payload into caller memory (checking optional
/// `buffer_length` in/out parameter).
///
/// # Safety
/// `dst` and `buf_len_ptr` satisfy `mode`.
unsafe fn write_port_message(
    dst: *mut PORT_MESSAGE,
    buf_len_ptr: *mut usize,
    msg: &Message,
    mode: i8,
) -> Result<(), NTSTATUS> {
    let needed = size_of::<PORT_MESSAGE>() + msg.payload.len();
    if !buf_len_ptr.is_null() {
        // SAFETY: per the contract.
        let avail = unsafe { capture::read(buf_len_ptr, mode) }?;
        if avail < needed {
            // SAFETY: report required size to caller.
            let _ = unsafe { capture::write(buf_len_ptr, needed, mode) };
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
    }
    let hdr = PORT_MESSAGE {
        DataLength: msg.payload.len() as u16,
        TotalLength: needed as u16,
        Type: msg.msg_type,
        DataInfoOffset: msg.data_info_offset,
        ClientId: CLIENT_ID {
            UniqueProcess: core::ptr::with_exposed_provenance_mut(msg.client_pid),
            UniqueThread: core::ptr::with_exposed_provenance_mut(msg.client_tid),
        },
        MessageId: msg.id.0,
        _pad: 0,
        ClientViewSizeOrCallbackId: msg.callback_id,
    };
    // SAFETY: per the contract.
    unsafe { capture::write(dst, hdr, mode) }?;
    if !msg.payload.is_empty() {
        // SAFETY: payload follows `PORT_MESSAGE`.
        let payload_dst = unsafe { dst.cast::<u8>().add(size_of::<PORT_MESSAGE>()) };
        // SAFETY: per the contract.
        unsafe { capture::copy_to_caller(payload_dst, &msg.payload, mode) }?;
    }
    if !buf_len_ptr.is_null() {
        // SAFETY: per the contract.
        unsafe { capture::write(buf_len_ptr, needed, mode) }?;
    }
    Ok(())
}

/// Capture optional send message attributes (Security, DataView, Handle, Context),
/// validating view section ownership against `port_id` and capping transferred
/// handle rights by the sender handle's actual granted access mask.
///
/// # Safety
/// `attr_ptr` is null or satisfies `mode`.
unsafe fn capture_send_attrs(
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
            st.sec_ctxs
                .iter()
                .find(|c| {
                    c.handle == s.ContextHandle && st.engine.can_use_section(port_id, c.port_id)
                })
                .map(|ctx| {
                    let tok = ctx.token.as_ref().map(|sr| {
                        // SAFETY: `sr` holds a live reference under `STATE`.
                        unsafe { ObRef::new(sr.body()) }
                    });
                    (tok, ctx.impersonation_level)
                })
        } else {
            None
        };
        if let Some(found) = found_ctx {
            sec_override = Some(found);
        } else if !s.QoS.is_null() {
            // SAFETY: per the contract.
            if let Ok(qos) = unsafe { capture::read(s.QoS, mode) } {
                sec_override = Some((None, qos.ImpersonationLevel.min(3)));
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
            st.sections
                .iter()
                .find(|s| s.id == sec_id)
                .is_some_and(|s| st.engine.can_use_section(port_id, s.port_id))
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
unsafe fn write_recv_attrs(
    receiving_port: PortId,
    attr_ptr: *mut ALPC_MESSAGE_ATTRIBUTES,
    msg: &Message,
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
                map_alpc_section_into_current(receiving_port, v.section_id, v.view_size)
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
            let _ = crate::svc::zw::ZwUnmapViewOfSection((-1isize) as *mut c_void, vbase);
        }
    } else if !opened_handles.is_empty() {
        attach_delivered_handles(msg.id.0, opened_handles);
    }
    res
}

/// Map an ALPC port section (`section_id`) authorized for `caller_port` into
/// the current process directly via `mm::view::map_view_in_space`.
fn map_alpc_section_into_current(
    caller_port: PortId,
    section_id: u64,
    req_size: usize,
) -> Result<(*mut c_void, usize), NTSTATUS> {
    let (sec_ref, sec_offset, sec_size, writable) = {
        let st = STATE.read();
        let sec = st
            .sections
            .iter()
            .find(|s| s.id == section_id)
            .ok_or(STATUS_INVALID_HANDLE)?;
        if !st.engine.can_use_section(caller_port, sec.port_id) {
            return Err(STATUS_INVALID_HANDLE);
        }
        // SAFETY: `sec.section` is live under `STATE`.
        let cloned = unsafe { ObRef::new(sec.section.body()) };
        (cloned, sec.offset, sec.size, sec.writable)
    };
    let map_size = if req_size == 0 {
        sec_size
    } else {
        req_size.min(sec_size)
    };
    let proc = ps::process::PsGetCurrentProcess().cast::<u8>();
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
            sec_ref.body(),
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
        if let Some(sec) = st.sections.iter_mut().find(|s| s.id == section_id) {
            sec.remote_view_base = base;
        }
    }
    Ok((
        core::ptr::with_exposed_provenance_mut(base as usize),
        size as usize,
    ))
}

/// Wait until a message arrives in `port_obj`'s inbox (or `timeout` expires).
fn wait_for_inbox_message(
    port_obj: &ObRef,
    port_id: PortId,
    timeout: Option<i64>,
    alertable: bool,
    mode: i8,
) -> Result<Message, NTSTATUS> {
    let p = port_obj.body().cast::<AlpcPort>();
    let deadline = timeout.map(|due| {
        if due == 0 {
            0
        } else {
            nk_ke::wait::deadline(due, crate::ke::time::system_time())
        }
    });
    loop {
        {
            let mut st = STATE.lock();
            match st.engine.try_receive(port_id) {
                Ok(Some(msg)) => {
                    let captured = st.take_pending_sender(msg.id.0);
                    let keep_signaled =
                        st.engine.has_messages(port_id) || st.engine.is_disconnected(port_id);
                    drop(st);
                    record_delivered_sender(
                        port_id,
                        msg.id.0,
                        msg.client_pid,
                        msg.client_tid,
                        msg.impersonation_level,
                        msg.expects_reply,
                        captured,
                    );
                    if !keep_signaled {
                        // SAFETY: `port_obj` keeps `AlpcPort` alive.
                        unsafe { wait::KeClearEvent(&raw mut (*p).ready) };
                        // Recheck to prevent lost wakeup between drop and clear.
                        let rd = STATE.read();
                        if rd.engine.has_messages(port_id) || rd.engine.is_disconnected(port_id) {
                            drop(rd);
                            // SAFETY: `port_obj` keeps `AlpcPort` alive.
                            unsafe { wait::KeSetEvent(&raw mut (*p).ready, 0, 0) };
                        }
                    }
                    return Ok(msg);
                }
                Ok(None) => {}
                Err(e) => return Err(alpc_err(e)),
            }
        }
        if timeout == Some(0) {
            return Err(STATUS_TIMEOUT);
        }
        // SAFETY: `port_obj` keeps `AlpcPort.ready` alive across wait.
        let wst = unsafe {
            wait::wait_as(
                Some((&raw mut (*p).ready).cast::<DISPATCHER_HEADER>()),
                deadline,
                mode,
                alertable,
            ) as NTSTATUS
        };
        if wst != STATUS_SUCCESS {
            return Err(wst);
        }
    }
}

// ============================================================================
// 23 NtAlpc* system services
// ============================================================================

/// Common port creation path for `NtAlpcCreatePort` and legacy `NtCreatePort`.
///
/// # Safety
/// `port_handle` must satisfy `mode`.
unsafe fn create_port_with_params(
    port_handle: *mut *mut c_void,
    oa: Option<capture::CapturedObjectAttributes>,
    flags: u32,
    max_len: usize,
    mode: i8,
) -> NTSTATUS {
    let (root, name, attrs, sd_ptr) = match oa {
        Some(o) => (
            o.root,
            o.name.unwrap_or_default(),
            o.attributes,
            o.security_descriptor,
        ),
        None => (core::ptr::null_mut(), Vec::new(), 0, core::ptr::null_mut()),
    };
    let start = match ob::resolve_namespace_root(root, name.is_empty(), mode) {
        Ok(s) => s,
        Err(st) => return st,
    };
    // SAFETY: `start` (when `Some`) holds a live directory reference.
    let parent_dir = unsafe { ob::resolve_parent_dir(start.as_ref().map(ObRef::body), &name) };
    // SAFETY: `parent_dir` (when `Some`) holds a live directory reference;
    // `sd_ptr` satisfies `mode`; `ALPC_PORT_TYPE.generic_mapping()` is static.
    let sd = match unsafe {
        crate::se::assign_created_sd_with_parent(
            parent_dir.as_ref().map(ObRef::body),
            sd_ptr,
            false,
            object::ALPC_PORT_TYPE.generic_mapping(),
            mode,
        )
    } {
        Ok(sd) => sd,
        Err(st) => return st,
    };

    let port_id = {
        let mut st = STATE.lock();
        match st.engine.create_connection_port(flags, max_len) {
            Ok(id) => id,
            Err(e) => return alpc_err(e),
        }
    };

    let leaf = (!name.is_empty()).then(|| ob::leaf(&name));
    let obj = match alloc_port_object(port_id, leaf) {
        Ok(o) => o,
        Err(st) => {
            let _ = STATE.lock().engine.remove_port(port_id);
            return st;
        }
    };
    if let Some(ref sd_bytes) = sd
        // SAFETY: `obj` is a newly created live `ALPC_PORT_TYPE` object.
        && !unsafe { ob::security::set(obj.body(), sd_bytes) }
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    {
        let mut st = STATE.lock();
        st.ports.push((port_id, obj.body().expose_provenance()));
    }

    let (target_ref, existed) = if !name.is_empty() {
        // SAFETY: `obj` is a fresh named `ALPC_PORT_TYPE` object.
        match unsafe {
            ob::insert_named(
                start.as_ref().map(ObRef::body),
                &name,
                obj.body(),
                &object::ALPC_PORT_TYPE,
                (attrs & OBJ_PERMANENT) != 0,
                (attrs & OBJ_OPENIF) != 0,
            )
        } {
            Ok((found, true)) => {
                // SAFETY: `insert_named` returned a new reference to the existing object.
                (unsafe { ObRef::adopt(found) }, true)
            }
            Ok((_, false)) => (obj, false),
            Err(st) => {
                if crate::kd::trace_miss() {
                    kprintln!(
                        "alpc-miss: create(\"{}\") -> {:#x}",
                        alloc::string::String::from_utf16_lossy(&name),
                        st as u32
                    );
                }
                return st;
            }
        }
    } else {
        (obj, false)
    };

    let granted = if existed {
        let force = (attrs & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0;
        // SAFETY: `target_ref` keeps the existing port object alive.
        match unsafe { ob::check_access(target_ref.body(), PORT_ALL_ACCESS, mode, force) } {
            Ok(g) => g,
            Err(st) => return st,
        }
    } else {
        PORT_ALL_ACCESS
    };
    let h = match open_port_handle(target_ref.body(), granted, attrs, mode) {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    if existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    }
}

/// `NtAlpcCreatePort`: create a listening ALPC connection port (named or unnamed).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCreatePort(
    port_handle: *mut *mut c_void,
    object_attributes: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let oa = match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(oa) => oa,
        Err(st) => return st,
    };
    let (flags, max_len) = if port_attributes.is_null() {
        (0u32, 65536usize)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(port_attributes, mode) } {
            Ok(pa) => (pa.Flags, pa.MaxMessageLength),
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    unsafe { create_port_with_params(port_handle, oa, flags, max_len, mode) }
}

/// Common implementation for `NtAlpcConnectPort` and `NtAlpcConnectPortEx`.
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
#[allow(clippy::too_many_arguments)]
unsafe fn connect_port_common(
    port_handle: *mut *mut c_void,
    root: *mut c_void,
    name: &[u16],
    oa_attrs: u32,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    flags: u32,
    connection_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    out_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    in_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
    mode: i8,
) -> NTSTATUS {
    if name.is_empty() {
        return STATUS_OBJECT_NAME_INVALID;
    }
    let (p_flags, max_len, qos_imp) = if port_attributes.is_null() {
        (0u32, 0usize, nk_alpc::SECURITY_IMPERSONATION)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(port_attributes, mode) } {
            Ok(pa) => {
                let imp = if pa.SecurityQos.Length >= 8 {
                    pa.SecurityQos.ImpersonationLevel
                } else {
                    nk_alpc::SECURITY_IMPERSONATION
                };
                (pa.Flags, pa.MaxMessageLength, imp)
            }
            Err(st) => return st,
        }
    };
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let (conn_cb_id, conn_payload) = if connection_message.is_null() {
        (0usize, Vec::new())
    } else {
        // SAFETY: per the contract.
        match unsafe { capture_port_message(connection_message, mode) } {
            Ok((h, p)) => (h.ClientViewSizeOrCallbackId, p),
            Err(st) => return st,
        }
    };

    // SAFETY: `parse_context` is null; connecting requires `PORT_CONNECT` (`SEC-2`).
    let (conn_obj, _) = match unsafe {
        ob::open_by_name(
            root,
            name,
            oa_attrs,
            Some(&object::ALPC_PORT_TYPE),
            PORT_CONNECT,
            mode,
            core::ptr::null_mut(),
        )
    } {
        Ok(found) => found,
        Err(st) => {
            if crate::kd::trace_miss() {
                kprintln!(
                    "alpc-miss: connect(\"{}\") -> {:#x}",
                    alloc::string::String::from_utf16_lossy(name),
                    st as u32
                );
            }
            return st;
        }
    };
    // SAFETY: `conn_obj` is a live `AlpcPort`.
    let conn_id = unsafe { (*conn_obj.body().cast::<AlpcPort>()).id };
    // SAFETY: per the contract.
    let CapturedSendAttrs {
        view: view_tx,
        handle: handle_tx,
        extra_handles: extra_handles_tx,
        msg_ctx,
        ..
    } = match unsafe { capture_send_attrs(conn_id, out_message_attributes, mode) } {
        Ok(a) => a,
        Err(st) => return st,
    };
    if let Some(ht) = handle_tx {
        release_handle_transfer(ht);
    }
    release_handle_transfers(extra_handles_tx);
    let (pid, tid) = current_ids();
    // Asynchronous ALPC connection (`NtAlpcConnectPort(Ex)` without
    // `ALPC_MSGFLG_SYNC_REQUEST`, used by `rpcrt4` for async LRPC binding):
    // return the client handle immediately and deliver `LPC_CONNECTION_REPLY`
    // asynchronously into the client port's inbox/IOCP.
    let is_async = (flags & ALPC_MSGFLG_SYNC_REQUEST) == 0;
    let waiter = (!is_async).then(WaiterEvent::new);
    let tok = waiter.as_ref().map_or(0, WaiterEvent::token);
    let sender_snap = capture_current_sender(conn_id);

    let (client_id, msg_id, ready_wake, old_pending) = {
        let mut st = STATE.lock();
        let (cid, mid, wake) = match st.engine.begin_connect(
            conn_id,
            pid,
            tid,
            conn_payload,
            view_tx,
            tok,
            p_flags,
            max_len,
        ) {
            Ok(r) => r,
            Err(e) => {
                drop(st);
                drop(sender_snap);
                return alpc_err(e);
            }
        };
        st.engine.set_impersonation_level(cid, qos_imp);
        if is_async {
            if msg_ctx != 0 {
                st.engine.set_pending_message_context(mid, msg_ctx);
            }
            if conn_cb_id != 0 {
                st.engine.set_pending_callback_id(mid, conn_cb_id);
            }
        }
        if let Some(ref w) = waiter {
            st.waiters.push((tok, w.clone()));
        }
        let old = st.stage_pending_sender(mid.0, sender_snap);
        let rw = ReadyWake::prepare(&mut st, wake);
        (cid, mid, rw, old)
    };
    drop(old_pending);

    // Create the client-side `AlpcPort` object now so it is registered before
    // the server accepts and sends messages back.
    let client_obj = match alloc_port_object(client_id, None) {
        Ok(o) => o,
        Err(st) => {
            let (rb_wakes, dropped, dropped_pending) = {
                let mut lock = STATE.lock();
                if tok != 0 {
                    lock.waiters.retain(|(t, _)| *t != tok);
                }
                let _ = lock.engine.abandon_pending(msg_id);
                let dp = lock.take_pending_sender(msg_id.0);
                let (wakes, dropped) = lock.engine.remove_port(client_id);
                let rb = wakes
                    .into_iter()
                    .map(|w| ReadyWake::prepare(&mut lock, w))
                    .collect::<Vec<_>>();
                (rb, dropped, dp)
            };
            drop(dropped_pending);
            for ht in dropped {
                release_handle_transfer(ht);
            }
            remove_delivered_sender(msg_id.0);
            for rw in rb_wakes {
                rw.fire();
            }
            return st;
        }
    };
    {
        let mut st = STATE.lock();
        st.ports
            .push((client_id, client_obj.body().expose_provenance()));
    }

    if is_async {
        let h = match open_port_handle(client_obj.body(), PORT_ALL_ACCESS, oa_attrs, mode) {
            Ok(h) => h,
            Err(st) => {
                let (rb_wakes, dropped, dropped_pending) = {
                    let mut lock = STATE.lock();
                    let _ = lock.engine.abandon_pending(msg_id);
                    let dp = lock.take_pending_sender(msg_id.0);
                    let (wakes, dropped) = lock.engine.remove_port(client_id);
                    let rb = wakes
                        .into_iter()
                        .map(|w| ReadyWake::prepare(&mut lock, w))
                        .collect::<Vec<_>>();
                    (rb, dropped, dp)
                };
                drop(dropped_pending);
                for ht in dropped {
                    release_handle_transfer(ht);
                }
                remove_delivered_sender(msg_id.0);
                for rw in rb_wakes {
                    rw.fire();
                }
                return st;
            }
        };
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
            let _ = handle::close_for(h, capture::handle_mode(mode));
            return st;
        }
        if !connection_message.is_null() {
            let msg_id_ptr = connection_message
                .cast::<u8>()
                .wrapping_add(core::mem::offset_of!(PORT_MESSAGE, MessageId))
                .cast::<u32>();
            // SAFETY: fault-protected write of kernel-assigned `MessageId`.
            let _ = unsafe { capture::write(msg_id_ptr, msg_id.0, mode) };
        }
        // Wake listening server / IOCP / kernel callback after client handle is installed.
        ready_wake.fire();
        return STATUS_SUCCESS;
    }

    // Wake listening server / IOCP / kernel callback!
    ready_wake.fire();

    // Wait for `NtAlpcAcceptConnectPort` (or disconnect/timeout).
    let alertable = (flags & ALPC_MSGFLG_WAIT_ALERTABLE) != 0;
    let wst = waiter
        .as_ref()
        .expect("sync connect has waiter")
        .wait_until(timeout_val, alertable, mode);
    let (outcome, abandoned, dropped_pending) = {
        let mut st = STATE.lock();
        st.waiters.retain(|(t, _)| *t != tok);
        if wst == STATUS_SUCCESS {
            (st.engine.take_reply(msg_id), false, None)
        } else {
            let dp = st.take_pending_sender(msg_id.0);
            (st.engine.abandon_pending(msg_id), true, dp)
        }
    };
    drop(dropped_pending);
    if abandoned {
        remove_delivered_sender(msg_id.0);
    }

    let Some(outcome) = outcome else {
        return if wst != STATUS_SUCCESS {
            wst
        } else {
            STATUS_PORT_DISCONNECTED
        };
    };

    match outcome {
        ReplyOutcome::Accepted { payload, view, .. } => {
            let reply_msg = Message {
                id: msg_id,
                msg_type: LPC_CONNECTION_REPLY,
                data_info_offset: 0,
                client_pid: pid,
                client_tid: tid,
                callback_id: 0,
                port_context: 0,
                message_context: 0,
                sequence: 0,
                impersonation_level: nk_alpc::SECURITY_IMPERSONATION,
                source_port: conn_id,
                expects_reply: false,
                payload,
                view,
                handle: None,
                extra_handles: Vec::new(),
            };
            if !connection_message.is_null() {
                // SAFETY: per the contract.
                if let Err(st) = unsafe {
                    write_port_message(connection_message, buffer_length, &reply_msg, mode)
                } {
                    return st;
                }
            }
            let attrs_res =
                // SAFETY: per the contract.
                unsafe { write_recv_attrs(client_id, in_message_attributes, &reply_msg, mode) };
            if let Err(st) = attrs_res {
                return st;
            }
            let h = match open_port_handle(client_obj.body(), PORT_ALL_ACCESS, oa_attrs, mode) {
                Ok(h) => h,
                Err(st) => return st,
            };
            // SAFETY: per the contract.
            if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
                let _ = handle::close_for(h, capture::handle_mode(mode));
                return st;
            }
            STATUS_SUCCESS
        }
        ReplyOutcome::Refused { payload } => {
            if !connection_message.is_null() && !payload.is_empty() {
                let msg = Message {
                    id: msg_id,
                    msg_type: LPC_CONNECTION_REPLY,
                    data_info_offset: 0,
                    client_pid: pid,
                    client_tid: tid,
                    callback_id: 0,
                    port_context: 0,
                    message_context: 0,
                    sequence: 0,
                    impersonation_level: nk_alpc::SECURITY_IMPERSONATION,
                    source_port: conn_id,
                    expects_reply: false,
                    payload,
                    view: None,
                    handle: None,
                    extra_handles: Vec::new(),
                };
                // SAFETY: best-effort copy of refusal payload.
                let _ =
                    unsafe { write_port_message(connection_message, buffer_length, &msg, mode) };
            }
            STATUS_PORT_CONNECTION_REFUSED
        }
        ReplyOutcome::Canceled => STATUS_CANCELLED,
        ReplyOutcome::Disconnected | ReplyOutcome::Replied(_) => STATUS_PORT_DISCONNECTED,
    }
}

/// `NtAlpcConnectPort` (11 args, 7 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcConnectPort(
    port_handle: *mut *mut c_void,
    port_name: *const UNICODE_STRING,
    object_attributes: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    flags: u32,
    _required_server_sid: *const c_void,
    connection_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    out_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    in_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let name = match unsafe { capture::capture_unicode_string(port_name, mode) } {
        Ok(n) => n,
        Err(st) => return st,
    };
    let (root, oa_attrs) = if object_attributes.is_null() {
        (core::ptr::null_mut(), 0)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(o)) => (o.root, o.attributes),
            Ok(None) => (core::ptr::null_mut(), 0),
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    unsafe {
        connect_port_common(
            port_handle,
            root,
            &name,
            oa_attrs,
            port_attributes,
            flags,
            connection_message,
            buffer_length,
            out_message_attributes,
            in_message_attributes,
            timeout,
            mode,
        )
    }
}

/// `NtAlpcConnectPortEx` (11 args, 7 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcConnectPortEx(
    port_handle: *mut *mut c_void,
    connection_port_oa: *const OBJECT_ATTRIBUTES,
    client_port_oa: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    flags: u32,
    _server_security_requirements: *const c_void,
    connection_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    out_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    in_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let Some(conn_oa) =
        (match unsafe { capture::capture_object_attributes(connection_port_oa, mode) } {
            Ok(o) => o,
            Err(st) => return st,
        })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let client_attrs = if client_port_oa.is_null() {
        conn_oa.attributes
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(client_port_oa, mode) } {
            Ok(Some(o)) => o.attributes,
            Ok(None) => conn_oa.attributes,
            Err(st) => return st,
        }
    };
    let name = conn_oa.name.unwrap_or_default();
    // SAFETY: per the contract.
    unsafe {
        connect_port_common(
            port_handle,
            conn_oa.root,
            &name,
            client_attrs,
            port_attributes,
            flags,
            connection_message,
            buffer_length,
            out_message_attributes,
            in_message_attributes,
            timeout,
            mode,
        )
    }
}

/// `NtAlpcAcceptConnectPort` (9 args, 5 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcAcceptConnectPort(
    port_handle: *mut *mut c_void,
    connection_port_handle: *mut c_void,
    _flags: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    port_context: *mut c_void,
    connection_request: *const PORT_MESSAGE,
    connection_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    accept_connection: u8,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_conn_obj, conn_id) = match ref_port(connection_port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    if connection_request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let (hdr, reply_payload) = match unsafe { capture_port_message(connection_request, mode) } {
        Ok(r) => r,
        Err(st) => return st,
    };
    let (p_flags, max_len) = if port_attributes.is_null() {
        (0u32, 0usize)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(port_attributes, mode) } {
            Ok(pa) => (pa.Flags, pa.MaxMessageLength),
            Err(st) => return st,
        }
    };
    let oa_attrs = if object_attributes.is_null() {
        0
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(o)) => o.attributes,
            Ok(None) => 0,
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    let CapturedSendAttrs {
        view: reply_view,
        handle: reply_handle,
        extra_handles: reply_extra_handles,
        ..
    } = match unsafe { capture_send_attrs(conn_id, connection_message_attributes, mode) } {
        Ok(a) => a,
        Err(st) => return st,
    };
    if let Some(ht) = reply_handle {
        release_handle_transfer(ht);
    }
    release_handle_transfers(reply_extra_handles);

    let accept_res = {
        let mut st = STATE.lock();
        match st.engine.accept_connect(
            conn_id,
            MessageId(hdr.MessageId),
            accept_connection != 0,
            port_context.addr(),
            reply_payload,
            reply_view,
            p_flags,
            max_len,
        ) {
            Ok((sid, wake)) => Ok((sid, ReadyWake::prepare(&mut st, wake))),
            Err(e) => Err(e),
        }
    };
    let (srv_id_opt, ready_wake) = match accept_res {
        Ok(r) => {
            remove_delivered_sender(hdr.MessageId);
            r
        }
        Err(e) => {
            remove_delivered_sender_if_owned(conn_id, hdr.MessageId);
            return alpc_err(e);
        }
    };

    if let Some(srv_id) = srv_id_opt {
        let srv_obj = match alloc_port_object(srv_id, None) {
            Ok(o) => o,
            Err(st) => {
                ready_wake.fire();
                let (rb_wakes, dropped) = {
                    let mut lock = STATE.lock();
                    let (wakes, dropped) = lock.engine.remove_port(srv_id);
                    let rb = wakes
                        .into_iter()
                        .map(|w| ReadyWake::prepare(&mut lock, w))
                        .collect::<Vec<_>>();
                    (rb, dropped)
                };
                release_handle_transfers(dropped);
                for rw in rb_wakes {
                    rw.fire();
                }
                return st;
            }
        };
        {
            let mut st = STATE.lock();
            st.ports.push((srv_id, srv_obj.body().expose_provenance()));
        }
        let h = match open_port_handle(srv_obj.body(), PORT_ALL_ACCESS, oa_attrs, mode) {
            Ok(h) => h,
            Err(st) => {
                ready_wake.fire();
                return st;
            }
        };
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
            let _ = handle::close_for(h, capture::handle_mode(mode));
            ready_wake.fire();
            return st;
        }
    }

    ready_wake.fire();
    STATUS_SUCCESS
}

/// `NtAlpcSendWaitReceivePort` (8 args, 4 stack): send an optional message
/// (new request, datagram, or reply to a pending request) and/or receive the
/// reply or next incoming message on `port_handle`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcSendWaitReceivePort(
    port_handle: *mut c_void,
    flags: u32,
    send_message: *const PORT_MESSAGE,
    send_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    receive_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    receive_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let alertable = (flags & ALPC_MSGFLG_WAIT_ALERTABLE) != 0;
    let (pid, tid) = current_ids();

    // Track whether we sent a synchronous request whose reply we should wait on.
    let mut sync_wait: Option<(MessageId, Arc<WaiterEvent>, usize)> = None;

    if !send_message.is_null() {
        // SAFETY: per the contract.
        let (hdr, payload) = match unsafe { capture_port_message(send_message, mode) } {
            Ok(r) => r,
            Err(st) => return st,
        };
        // SAFETY: per the contract.
        let CapturedSendAttrs {
            view: view_tx,
            handle: handle_tx,
            extra_handles: extra_handles_tx,
            msg_ctx,
            sec_override,
        } = match unsafe { capture_send_attrs(port_id, send_message_attributes, mode) } {
            Ok(a) => a,
            Err(st) => return st,
        };

        let low_type = hdr.Type & 0xFF;
        let is_release_delivered = hdr.MessageId != 0
            && (flags & ALPC_MSGFLG_REPLY_MESSAGE) == 0
            && (low_type == LPC_REPLY || (flags & ALPC_MSGFLG_RELEASE_MESSAGE) != 0)
            && view_tx.is_none()
            && handle_tx.is_none()
            && extra_handles_tx.is_empty()
            && release_delivered_reply(port_id, hdr.MessageId);
        let explicit_reply = low_type == LPC_REPLY || (flags & ALPC_MSGFLG_REPLY_MESSAGE) != 0;
        let is_reply = !is_release_delivered
            && (explicit_reply
                || (hdr.MessageId != 0
                    && STATE
                        .read()
                        .engine
                        .is_pending_reply(port_id, MessageId(hdr.MessageId))));

        if is_release_delivered {
            // Receiver is disposing of a delivered non-reply-expecting message
            // (e.g., an `LPC_REPLY` whose handle/view attributes have been
            // queried). Its `DELIVERED_SENDERS` entry has been released above.
        } else if is_reply {
            let reply_sender = capture_current_sender(port_id);
            let (ready_wake, old_pending) = {
                let mut st = STATE.lock();
                let wake = match st.engine.send_reply(
                    port_id,
                    MessageId(hdr.MessageId),
                    pid,
                    tid,
                    payload,
                    view_tx,
                    handle_tx,
                ) {
                    Ok(w) => w,
                    Err(e) => {
                        drop(st);
                        drop(reply_sender);
                        remove_delivered_sender_if_owned(port_id, hdr.MessageId);
                        if let Some(ht) = handle_tx {
                            release_handle_transfer(ht);
                        }
                        release_handle_transfers(extra_handles_tx);
                        return alpc_err(e);
                    }
                };
                st.engine.set_message_extra_handles(
                    wake.port,
                    MessageId(hdr.MessageId),
                    extra_handles_tx,
                );
                let mut reply_sender = reply_sender;
                if let Some(dp) = wake.port {
                    reply_sender.dest_port = dp;
                }
                let old = st.stage_pending_sender(hdr.MessageId, reply_sender);
                (ReadyWake::prepare(&mut st, wake), old)
            };
            drop(old_pending);
            remove_delivered_sender(hdr.MessageId);
            ready_wake.fire();
        } else {
            let is_sync = !receive_message.is_null()
                && ((flags & ALPC_MSGFLG_SYNC_REQUEST) != 0
                    || low_type == 0
                    || low_type == LPC_REQUEST);
            let port_has_iocp =
                receive_message.is_null() && STATE.read().engine.port_has_iocp(port_id);
            let is_async_req = receive_message.is_null()
                && (low_type == LPC_REQUEST
                    || (low_type == 0
                        && (msg_ctx != 0
                            || hdr.ClientViewSizeOrCallbackId != 0
                            || (hdr.Type & 0x2000) != 0
                            || port_has_iocp)));
            let expects_reply = is_sync || is_async_req;
            let waiter = is_sync.then(WaiterEvent::new);
            let tok = waiter.as_ref().map_or(0, WaiterEvent::token);
            let mut sender_snap = capture_current_sender(port_id);
            let imp_override = if let Some((sec_tok, imp)) = sec_override {
                if let Some(t) = sec_tok {
                    sender_snap.token = Some(SendRef::from_obref(t));
                }
                Some(imp)
            } else {
                None
            };

            let (msg_id, ready_wake, old_pending) = {
                let mut st = STATE.lock();
                let send_res = if mode == nk_ntabi::io::KERNEL_MODE {
                    st.engine.send_message_kernel(
                        port_id,
                        hdr.Type,
                        hdr.DataInfoOffset,
                        pid,
                        tid,
                        msg_ctx,
                        payload,
                        view_tx,
                        handle_tx,
                        expects_reply,
                        tok,
                    )
                } else {
                    st.engine.send_message(
                        port_id,
                        hdr.Type,
                        hdr.DataInfoOffset,
                        pid,
                        tid,
                        msg_ctx,
                        payload,
                        view_tx,
                        handle_tx,
                        expects_reply,
                        tok,
                    )
                };
                let (mid, wake) = match send_res {
                    Ok(r) => r,
                    Err(e) => {
                        drop(st);
                        drop(sender_snap);
                        if let Some(ht) = handle_tx {
                            release_handle_transfer(ht);
                        }
                        release_handle_transfers(extra_handles_tx);
                        return alpc_err(e);
                    }
                };
                st.engine
                    .set_message_extra_handles(wake.port, mid, extra_handles_tx);
                if let (Some(dp), Some(imp)) = (wake.port, imp_override) {
                    st.engine.set_message_impersonation(dp, mid, imp);
                }
                if is_async_req && hdr.ClientViewSizeOrCallbackId != 0 {
                    st.engine
                        .set_pending_callback_id(mid, hdr.ClientViewSizeOrCallbackId);
                }
                if let Some(ref w) = waiter {
                    st.waiters.push((tok, w.clone()));
                }
                let mut sender_snap = sender_snap;
                if let Some(dp) = wake.port {
                    sender_snap.dest_port = dp;
                }
                let old = st.stage_pending_sender(mid.0, sender_snap);
                let rw = ReadyWake::prepare(&mut st, wake);
                (mid, rw, old)
            };
            drop(old_pending);
            // Echo the kernel-assigned `MessageId` back into `send_message`
            // (matching Windows `AlpcpSendMessage`, needed for async RPC tracking).
            if expects_reply {
                let msg_id_ptr = send_message
                    .cast::<u8>()
                    .wrapping_add(core::mem::offset_of!(PORT_MESSAGE, MessageId))
                    .cast::<u32>()
                    .cast_mut();
                // SAFETY: fault-protected write; ignore if caller passed read-only buffer.
                let _ = unsafe { capture::write(msg_id_ptr, msg_id.0, mode) };
            }
            ready_wake.fire();
            if let Some(w) = waiter {
                sync_wait = Some((msg_id, w, tok));
            }
        }
    }

    if receive_message.is_null() {
        return STATUS_SUCCESS;
    }

    // Receive path: either wait for our synchronous reply, or dequeue the next
    // message from `port_id`'s inbox.
    let delivered = if let Some((msg_id, waiter, tok)) = sync_wait {
        let wst = waiter.wait_until(timeout_val, alertable, mode);
        let (outcome, abandoned, captured_reply) = {
            let mut st = STATE.lock();
            st.waiters.retain(|(t, _)| *t != tok);
            let cap = st.take_pending_sender(msg_id.0);
            if wst == STATUS_SUCCESS {
                (st.engine.take_reply(msg_id), false, cap)
            } else {
                let abandoned = st.engine.abandon_pending(msg_id);
                let out = if let Some(ReplyOutcome::Replied(m)) = abandoned {
                    if m.handle.is_some() || !m.extra_handles.is_empty() {
                        drop(st);
                        if let Some(ht) = m.handle {
                            release_handle_transfer(ht);
                        }
                        release_handle_transfers(m.extra_handles);
                    }
                    None
                } else {
                    abandoned
                };
                (out, true, cap)
            }
        };
        if abandoned {
            drop(captured_reply);
            remove_delivered_sender(msg_id.0);
        } else if let Some(ReplyOutcome::Replied(ref m)) = outcome {
            record_delivered_sender(
                port_id,
                m.id.0,
                m.client_pid,
                m.client_tid,
                m.impersonation_level,
                false,
                captured_reply,
            );
        } else {
            drop(captured_reply);
        }
        match outcome {
            Some(ReplyOutcome::Replied(msg)) => msg,
            Some(ReplyOutcome::Canceled) => return STATUS_CANCELLED,
            Some(ReplyOutcome::Disconnected) => return STATUS_PORT_DISCONNECTED,
            Some(_) => return STATUS_PORT_DISCONNECTED,
            None => {
                return if wst != STATUS_SUCCESS {
                    wst
                } else {
                    STATUS_PORT_DISCONNECTED
                };
            }
        }
    } else {
        match wait_for_inbox_message(&port_obj, port_id, timeout_val, alertable, mode) {
            Ok(msg) => msg,
            Err(st) => return st,
        }
    };

    // SAFETY: per the contract.
    if let Err(st) = unsafe { write_port_message(receive_message, buffer_length, &delivered, mode) }
    {
        if let Some(ht) = delivered.handle {
            release_handle_transfer(ht);
        }
        release_handle_transfers(delivered.extra_handles);
        return st;
    }
    let attrs_res =
        // SAFETY: per the contract.
        unsafe { write_recv_attrs(port_id, receive_message_attributes, &delivered, mode) };
    if let Err(st) = attrs_res {
        return st;
    }
    STATUS_SUCCESS
}

/// `NtAlpcDisconnectPort`: disconnect an ALPC port and notify peers/waiters.
pub extern "C" fn NtAlpcDisconnectPort(port_handle: *mut c_void, _flags: u32) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let wakes = {
        let mut st = STATE.lock();
        let ws = st.engine.disconnect(port_id);
        ws.into_iter()
            .map(|w| ReadyWake::prepare(&mut st, w))
            .collect::<Vec<_>>()
    };
    for rw in wakes {
        rw.fire();
    }
    STATUS_SUCCESS
}

/// `NtAlpcCancelMessage`: cancel a pending message named in `message_context`.
///
/// # Safety
/// `message_context` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCancelMessage(
    port_handle: *mut c_void,
    _flags: u32,
    message_context: *mut ALPC_CONTEXT_ATTR,
) -> NTSTATUS {
    let mode = capture::mode();
    let Ok((_port_obj, port_id)) = ref_port(port_handle, mode) else {
        return STATUS_INVALID_PORT_HANDLE;
    };
    if message_context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let ctx = match unsafe { capture::read(message_context, mode) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let (rw, dropped_handle, dropped_pending) = {
        let mut st = STATE.lock();
        match st.engine.cancel_message(port_id, MessageId(ctx.MessageId)) {
            Ok((w, dropped)) => {
                let dp = st.take_pending_sender(ctx.MessageId);
                (ReadyWake::prepare(&mut st, w), dropped, dp)
            }
            Err(e) => return alpc_err(e),
        }
    };
    drop(dropped_pending);
    remove_delivered_sender(ctx.MessageId);
    release_handle_transfers(dropped_handle);
    rw.fire();
    STATUS_SUCCESS
}

/// `NtAlpcSetInformation`: configure an ALPC port (notably
/// `AlpcAssociateCompletionPortInformation` for `ntdll!TpAllocAlpcCompletion`).
///
/// # Safety
/// `port_information` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcSetInformation(
    port_handle: *mut c_void,
    port_information_class: u32,
    port_information: *const c_void,
    length: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    match port_information_class {
        ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION => {
            if (length as usize) < size_of::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>()
                || port_information.is_null()
            {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let info = match unsafe {
                capture::read(
                    port_information.cast::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>(),
                    mode,
                )
            } {
                Ok(i) => i,
                Err(st) => return st,
            };
            let new_iocp = if info.CompletionPort.is_null() {
                None
            } else {
                let (iocp_ref, _) = match handle::reference_for(
                    info.CompletionPort as u64,
                    Some(&raw const object::IO_COMPLETION_TYPE),
                    0,
                    capture::handle_mode(mode),
                ) {
                    Ok(r) => r,
                    Err(st) => return st,
                };
                Some((
                    iocp_ref.into_raw().expose_provenance(),
                    info.CompletionKey.addr(),
                ))
            };

            let p = port_obj.body().cast::<AlpcPort>();
            let new_ptr = new_iocp.map_or(0, |(ptr, _)| ptr);
            let (old_ptr, post_iocp) = {
                let mut st = STATE.lock();
                if let Err(e) = st.engine.associate_iocp(port_id, new_iocp) {
                    drop(st);
                    if new_ptr != 0 {
                        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(new_ptr);
                        // SAFETY: drop unused IOCP reference.
                        unsafe { object::dereference(ptr) };
                    }
                    return alpc_err(e);
                }
                // SAFETY: `port_obj` keeps `AlpcPort` alive.
                let old = unsafe { (*p).iocp_ref.swap(new_ptr, Ordering::AcqRel) };
                // Take an independent `ObRef` while `STATE` holds the association so
                // a concurrent rebind cannot free the IOCP before `completion::post`.
                let post = if let Some((iocp_ptr, key)) = new_iocp
                    && st.engine.has_messages(port_id)
                {
                    let ptr = core::ptr::with_exposed_provenance_mut::<u8>(iocp_ptr);
                    // SAFETY: `iocp_ref` holds a live reference while under `STATE`.
                    Some((unsafe { ObRef::new(ptr) }, key))
                } else {
                    None
                };
                (old, post)
            };
            if old_ptr != 0 {
                let ptr = core::ptr::with_exposed_provenance_mut::<u8>(old_ptr);
                // SAFETY: `iocp_ref` held one reference to the prior IOCP.
                unsafe { object::dereference(ptr) };
            }
            // If messages are already queued, immediately notify the newly associated IOCP.
            if let Some((iocp_held, key)) = post_iocp {
                // SAFETY: `iocp_held` keeps the `IO_COMPLETION_TYPE` object alive.
                let _ = unsafe { completion::post(iocp_held.body(), key, 0, STATUS_SUCCESS, 0) };
            }
            STATUS_SUCCESS
        }
        ALPC_REGISTER_CALLBACK_INFORMATION => {
            if capture::is_user(mode) {
                return STATUS_ACCESS_DENIED;
            }
            if (length as usize) < size_of::<ALPC_REGISTER_CALLBACK>() || port_information.is_null()
            {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: kernel-mode caller per check above.
            let info = unsafe {
                port_information
                    .cast::<ALPC_REGISTER_CALLBACK>()
                    .read_unaligned()
            };
            let new_cb = if info.CallbackObject.is_null() {
                None
            } else {
                let cb_body = info.CallbackObject.cast::<u8>();
                // SAFETY: kernel caller passes a `PCALLBACK_OBJECT` from `ExCreateCallback`.
                let is_cb = unsafe {
                    core::ptr::eq(object::type_of(cb_body), &raw const object::CALLBACK_TYPE)
                };
                if !is_cb {
                    return STATUS_OBJECT_TYPE_MISMATCH;
                }
                // SAFETY: verified live `CALLBACK_TYPE` object; take a reference.
                unsafe { object::reference(cb_body) };
                Some((cb_body.expose_provenance(), info.CallbackContext.addr()))
            };

            let p = port_obj.body().cast::<AlpcPort>();
            let new_ptr = new_cb.map_or(0, |(ptr, _)| ptr);
            let (old_ptr, post_cb) = {
                let mut st = STATE.lock();
                if let Err(e) = st.engine.associate_callback(port_id, new_cb) {
                    drop(st);
                    if new_ptr != 0 {
                        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(new_ptr);
                        // SAFETY: release unused callback reference.
                        unsafe { object::dereference(ptr) };
                    }
                    return alpc_err(e);
                }
                // SAFETY: `port_obj` keeps `AlpcPort` alive.
                let old = unsafe { (*p).callback_ref.swap(new_ptr, Ordering::AcqRel) };
                let post = if let Some((cb_ptr, ctx)) = new_cb
                    && st.engine.has_messages(port_id)
                {
                    let ptr = core::ptr::with_exposed_provenance_mut::<u8>(cb_ptr);
                    // SAFETY: `callback_ref` holds a live reference while under `STATE`.
                    Some((unsafe { ObRef::new(ptr) }, ctx))
                } else {
                    None
                };
                (old, post)
            };
            if old_ptr != 0 {
                let ptr = core::ptr::with_exposed_provenance_mut::<u8>(old_ptr);
                // SAFETY: `callback_ref` held one reference to the prior callback object.
                unsafe { object::dereference(ptr) };
            }
            if let Some((cb_held, ctx)) = post_cb {
                // SAFETY: `cb_held` keeps the `CALLBACK_TYPE` object alive; `STATE` is dropped.
                unsafe {
                    crate::ex::callback::ExNotifyCallback(
                        cb_held.body().cast(),
                        core::ptr::with_exposed_provenance_mut(ctx),
                        core::ptr::null_mut(),
                    );
                }
            }
            STATUS_SUCCESS
        }
        ALPC_BASIC_INFORMATION_CLASS
        | ALPC_PORT_INFORMATION_CLASS_ATTR
        | ALPC_REGISTER_COMPLETION_LIST_INFORMATION
        | ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION
        | ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT
        | ALPC_COMPLETION_LIST_RUNDOWN_INFORMATION
        | ALPC_WAIT_FOR_PORT_REFERENCES => STATUS_SUCCESS,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtAlpcQueryInformation` (5 args, 1 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcQueryInformation(
    port_handle: *mut c_void,
    port_information_class: u32,
    port_information: *mut c_void,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let (flags, seq, ctx, max_len) = match STATE.read().engine.basic_info(port_id) {
        Ok(i) => i,
        Err(e) => return alpc_err(e),
    };
    match port_information_class {
        ALPC_BASIC_INFORMATION_CLASS => {
            let needed = size_of::<ALPC_BASIC_INFORMATION>() as u32;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if length < needed || port_information.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = ALPC_BASIC_INFORMATION {
                Flags: flags,
                SequenceNo: seq,
                PortContext: core::ptr::with_exposed_provenance_mut(ctx),
            };
            // SAFETY: per the contract.
            match unsafe {
                capture::write(
                    port_information.cast::<ALPC_BASIC_INFORMATION>(),
                    info,
                    mode,
                )
            } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        ALPC_MAX_ALLOWED_MESSAGE_LENGTH_INFORMATION => {
            let needed = size_of::<usize>() as u32;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if length < needed || port_information.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            match unsafe { capture::write(port_information.cast::<usize>(), max_len, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        ALPC_SERVER_INFORMATION_CLASS => {
            if length < 16 || port_information.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: `port_obj` is a live `AlpcPort`.
            let owner_pid = unsafe { (*port_obj.body().cast::<AlpcPort>()).owner_pid };
            let mut buf = [0u8; 24];
            buf[8..16].copy_from_slice(&(owner_pid as u64).to_le_bytes());
            let copy_len = (length as usize).min(buf.len());
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, copy_len as u32, mode) };
            }
            // SAFETY: per the contract.
            match unsafe {
                capture::copy_to_caller(port_information.cast(), &buf[..copy_len], mode)
            } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtAlpcQueryInformationMessage` (6 args, 2 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcQueryInformationMessage(
    port_handle: *mut c_void,
    port_message: *const PORT_MESSAGE,
    message_information_class: u32,
    message_information: *mut c_void,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let Ok((_obj, port_id)) = ref_port(port_handle, mode) else {
        return STATUS_INVALID_PORT_HANDLE;
    };
    if port_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let hdr = match unsafe { capture::read(port_message, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return STATUS_INVALID_PARAMETER;
    };
    match message_information_class {
        ALPC_MESSAGE_TOKEN_MODIFIED_ID_INFORMATION => {
            let needed = 8u32;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if length < needed || message_information.is_null() {
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: per the contract.
            match unsafe { capture::write(message_information.cast::<u64>(), 1u64, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        ALPC_MESSAGE_SID_INFORMATION => {
            // LocalSystem SID (`S-1-5-18`, 12 bytes).
            let sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, sid.len() as u32, mode) };
            }
            if (length as usize) < sid.len() || message_information.is_null() {
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: per the contract.
            match unsafe { capture::copy_to_caller(message_information.cast(), &sid, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        ALPC_MESSAGE_HANDLE_INFORMATION => {
            let needed = size_of::<ALPC_MESSAGE_HANDLE_INFO>() as u32;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if length < needed || message_information.is_null() {
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: per the contract.
            let mut req = match unsafe {
                capture::read(message_information.cast::<ALPC_MESSAGE_HANDLE_INFO>(), mode)
            } {
                Ok(r) => r,
                Err(st) => return st,
            };
            let Some(&dh) = sender.handles.get(req.Index as usize) else {
                return STATUS_NO_MORE_ENTRIES;
            };
            req.Flags = 0;
            req.Handle = dh.handle as u32;
            req.ObjectType = dh.object_type;
            req.GrantedAccess = dh.granted_access;
            // SAFETY: per the contract.
            match unsafe {
                capture::write(
                    message_information.cast::<ALPC_MESSAGE_HANDLE_INFO>(),
                    req,
                    mode,
                )
            } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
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
        match handle::reference_for(
            section_handle as u64,
            Some(&raw const object::SECTION_TYPE),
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

    let sec_id = {
        let mut st = STATE.lock();
        let id = st.next_section_id;
        st.next_section_id = st.next_section_id.wrapping_add(1).max(1);
        st.sections.push(AlpcSection {
            id,
            port_id,
            section: SendRef::from_obref(sec_ref),
            offset: 0,
            size,
            writable,
            remote_view_base: 0,
        });
        id
    };

    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(alpc_section_handle, sec_id as *mut c_void, mode) } {
        STATE
            .lock()
            .sections
            .retain(|s| !(s.id == sec_id && s.port_id == port_id));
        return st;
    }
    if !actual_section_size.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(actual_section_size, size, mode) } {
            STATE
                .lock()
                .sections
                .retain(|s| !(s.id == sec_id && s.port_id == port_id));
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
    let sec_id = section_handle as u64;
    let removed = {
        let mut st = STATE.lock();
        st.sections
            .iter()
            .position(|s| s.id == sec_id && s.port_id == port_id)
            .map(|pos| st.sections.remove(pos))
    };
    if removed.is_some() {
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
    let (base, size) =
        match map_alpc_section_into_current(port_id, attr.SectionHandle as u64, attr.ViewSize) {
            Ok(r) => r,
            Err(st) => return st,
        };
    attr.ViewBase = base;
    attr.ViewSize = size;
    // SAFETY: per the contract.
    match unsafe { capture::write(view_attributes, attr, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => {
            let _ = crate::svc::zw::ZwUnmapViewOfSection((-1isize) as *mut c_void, base);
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
    crate::svc::zw::ZwUnmapViewOfSection((-1isize) as *mut c_void, view_base)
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
        let port_reserves = st.reserves.iter().filter(|r| r.1 == port_id).count();
        if port_reserves >= MAX_ALPC_RESERVES || st.reserves.try_reserve(1).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let id = st.next_reserve_id;
        st.next_reserve_id = st.next_reserve_id.wrapping_add(1).max(1);
        st.reserves.push((id, port_id, message_size));
        id
    };
    if !resource_id.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(resource_id, id as *mut c_void, mode) } {
            STATE
                .lock()
                .reserves
                .retain(|&(rid, pid, _)| !(rid == id && pid == port_id));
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
    st.reserves
        .retain(|&(id, pid, _)| !(id == rid && pid == port_id));
    STATUS_SUCCESS
}

/// `NtAlpcCreateSecurityContext`: capture the caller's token as an ALPC
/// security context handle.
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
    // Read requested impersonation level from `attr.QoS` if supplied.
    let imp_level = if attr.QoS.is_null() {
        nk_alpc::SECURITY_IMPERSONATION
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(attr.QoS, mode) } {
            Ok(qos) => qos.ImpersonationLevel.min(3),
            Err(st) => return st,
        }
    };
    // Capture caller's effective token (impersonation token if impersonating,
    // else current process primary token).
    let captured = capture_current_sender(port_id);
    let tok_ref = captured.token;
    const MAX_PORT_SEC_CTXS: usize = 1024;
    let ctx_id = {
        let mut st = STATE.lock();
        let port_ctxs = st.sec_ctxs.iter().filter(|c| c.port_id == port_id).count();
        if port_ctxs >= MAX_PORT_SEC_CTXS || st.sec_ctxs.try_reserve(1).is_err() {
            drop(st);
            drop(tok_ref);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let id = st.next_sec_id;
        st.next_sec_id = st.next_sec_id.wrapping_add(1).max(1);
        st.sec_ctxs.push(SecCtx {
            handle: id,
            port_id,
            token: tok_ref,
            impersonation_level: imp_level,
        });
        id
    };
    attr.ContextHandle = ctx_id;
    // SAFETY: per the contract.
    match unsafe { capture::write(security_attribute, attr, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => {
            let removed = {
                let mut g = STATE.lock();
                g.sec_ctxs
                    .iter()
                    .position(|c| c.handle == ctx_id && c.port_id == port_id)
                    .map(|pos| g.sec_ctxs.remove(pos))
            };
            drop(removed);
            st
        }
    }
}

/// `NtAlpcDeleteSecurityContext`: delete an ALPC security context.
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
    let mut st = STATE.lock();
    st.sec_ctxs
        .retain(|c| !(c.handle == cid && c.port_id == port_id));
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

/// `NtAlpcImpersonateClientOfPort`: impersonate the sender of `message`.
///
/// # Safety
/// `message` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcImpersonateClientOfPort(
    port_handle: *mut c_void,
    message: *const PORT_MESSAGE,
    _flags: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let Ok((_obj, port_id)) = ref_port(port_handle, mode) else {
        return STATUS_INVALID_PORT_HANDLE;
    };
    if message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let hdr = match unsafe { capture::read(message, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return STATUS_INVALID_PARAMETER;
    };
    if sender.impersonation_level == 0 {
        // `SecurityAnonymous`: impersonate the anonymous token rather than the
        // client's real identity.
        return crate::se::impersonate::ZwImpersonateAnonymousToken((-2isize) as *mut c_void);
    }
    let level = sender.impersonation_level.min(2);
    let Some(tok_ref) = sender.sender_token else {
        return STATUS_NO_TOKEN;
    };
    // SAFETY: current thread and send-time snapshotted `tok_ref` are live;
    // `PsImpersonateClient` takes its own reference (`SEC-8`). Pass
    // `copy_on_open = 1` so `NtOpenThreadToken` duplicates a captured primary
    // token into a `TokenType::Impersonation` token (required by `NtAccessCheck`).
    unsafe {
        crate::se::impersonate::PsImpersonateClient(
            ps::KeGetCurrentThread(),
            tok_ref.body().cast(),
            1,
            0,
            level,
        )
    }
}

/// `NtAlpcImpersonateClientContainerOfPort`: impersonate the client container
/// (delegates to client impersonation in NK's single host silo).
///
/// # Safety
/// `message` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcImpersonateClientContainerOfPort(
    port_handle: *mut c_void,
    message: *const PORT_MESSAGE,
    flags: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { NtAlpcImpersonateClientOfPort(port_handle, message, flags) }
}

/// `NtAlpcOpenSenderProcess` (6 args, 2 stack): open a handle to the process
/// that sent `port_message`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcOpenSenderProcess(
    process_handle: *mut *mut c_void,
    port_handle: *mut c_void,
    port_message: *const PORT_MESSAGE,
    _flags: u32,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    let Ok((_obj, port_id)) = ref_port(port_handle, mode) else {
        return STATUS_INVALID_PORT_HANDLE;
    };
    if port_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let hdr = match unsafe { capture::read(port_message, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return STATUS_INVALID_PARAMETER;
    };
    let _ = object_attributes;
    let Some(held) = sender.sender_process else {
        return STATUS_INVALID_CID;
    };
    // SAFETY: `held` keeps the send-time snapshotted `EPROCESS` alive (`SEC-8`).
    let granted =
        match unsafe { ps::check_process_or_thread_access(held.body(), desired_access, mode) } {
            Ok(g) => g,
            Err(st) => return st,
        };
    let kernel_handle = !capture::is_user(mode);
    // SAFETY: `held` keeps `EPROCESS` alive.
    let h = match unsafe {
        handle::open_with(
            held.body(),
            granted,
            Attributes {
                inherit: false,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(process_handle, h as *mut c_void, mode) } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// `NtAlpcOpenSenderThread` (6 args, 2 stack): open a handle to the thread
/// that sent `port_message`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcOpenSenderThread(
    thread_handle: *mut *mut c_void,
    port_handle: *mut c_void,
    port_message: *const PORT_MESSAGE,
    _flags: u32,
    desired_access: u32,
    _object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    let Ok((_obj, port_id)) = ref_port(port_handle, mode) else {
        return STATUS_INVALID_PORT_HANDLE;
    };
    if port_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let hdr = match unsafe { capture::read(port_message, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(held) = sender.sender_thread else {
        return STATUS_INVALID_CID;
    };
    // SAFETY: `held` keeps the send-time snapshotted `ETHREAD` alive; includes
    // `SeDebugPrivilege` bypass matching `NtAlpcOpenSenderProcess` (`SEC-8`).
    let granted =
        match unsafe { ps::check_process_or_thread_access(held.body(), desired_access, mode) } {
            Ok(g) => g,
            Err(st) => return st,
        };
    let kernel_handle = !capture::is_user(mode);
    // SAFETY: `held` keeps `ETHREAD` alive.
    let h = match unsafe {
        handle::open_with(
            held.body(),
            granted,
            Attributes {
                inherit: false,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(thread_handle, h as *mut c_void, mode) } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

// ============================================================================
// Legacy LPC syscalls (mapped directly onto ALPC, as Windows 10 does)
// ============================================================================

/// `NtConnectPort` (8 args, 4 stack): legacy LPC connection (used by `smss.exe`
/// and `ntdll!RtlConnectToSm`).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtConnectPort(
    port_handle: *mut *mut c_void,
    port_name: *const UNICODE_STRING,
    security_qos: *const SECURITY_QUALITY_OF_SERVICE,
    client_view: *mut PORT_VIEW,
    _server_view: *mut REMOTE_PORT_VIEW,
    max_message_length: *mut u32,
    connection_information: *mut u8,
    connection_information_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let qos_imp = if security_qos.is_null() {
        nk_alpc::SECURITY_IMPERSONATION
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(security_qos, mode) } {
            Ok(q) if q.Length >= 8 => q.ImpersonationLevel,
            Ok(_) => nk_alpc::SECURITY_IMPERSONATION,
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    let name = match unsafe { capture::capture_unicode_string(port_name, mode) } {
        Ok(n) => n,
        Err(st) => return st,
    };
    let conn_len = if connection_information.is_null() || connection_information_length.is_null() {
        0usize
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(connection_information_length, mode) } {
            Ok(n) => (n as usize).min(MAX_INLINE_MSG),
            Err(st) => return st,
        }
    };
    let conn_payload = if conn_len > 0 {
        // SAFETY: per the contract.
        match unsafe { capture::capture_bytes(connection_information, conn_len, mode) } {
            Ok(b) => b,
            Err(st) => return st,
        }
    } else {
        Vec::new()
    };

    // Resolve target connection port (connecting requires `PORT_CONNECT`, `SEC-2`).
    // SAFETY: `parse_context` is null.
    let (conn_obj, _) = match unsafe {
        ob::open_by_name(
            core::ptr::null_mut(),
            &name,
            0,
            Some(&object::ALPC_PORT_TYPE),
            PORT_CONNECT,
            mode,
            core::ptr::null_mut(),
        )
    } {
        Ok(f) => f,
        Err(st) => {
            if crate::kd::trace_miss() {
                kprintln!(
                    "alpc-miss: NtConnectPort(\"{}\") -> {:#x}",
                    alloc::string::String::from_utf16_lossy(&name),
                    st as u32
                );
            }
            return st;
        }
    };
    // SAFETY: `conn_obj` is a live `AlpcPort`.
    let conn_id = unsafe { (*conn_obj.body().cast::<AlpcPort>()).id };

    // Optional LPC `ClientView` (`PORT_VIEW`): map the client's section into the
    // caller's address space and attach it as an ALPC `ViewTransfer` so the
    // server (`csrss.exe`) maps the same backing frames into its own space.
    const SECTION_MAP_WRITE: u32 = 0x0002;
    const SECTION_MAP_READ: u32 = 0x0004;
    let mut mapped_client_view: Option<(PORT_VIEW, u64, u64)> = None;
    let mut view_tx: Option<ViewTransfer> = None;
    if !client_view.is_null() {
        // SAFETY: per the contract.
        let mut pv = match unsafe { capture::read(client_view, mode) } {
            Ok(v) => v,
            Err(st) => return st,
        };
        if !pv.SectionHandle.is_null() && pv.ViewSize > 0 {
            let (sec_ref, _) = match handle::reference_for(
                pv.SectionHandle as u64,
                Some(&raw const object::SECTION_TYPE),
                SECTION_MAP_READ | SECTION_MAP_WRITE,
                capture::handle_mode(mode),
            ) {
                Ok(found) => found,
                Err(st) => return st,
            };
            let cur_proc = ps::process::PsGetCurrentProcess().cast::<u8>();
            // SAFETY: current process is live.
            let Some(space) = (unsafe { ps::process::address_space(cur_proc) }) else {
                return STATUS_INVALID_HANDLE;
            };
            let sec_offset = u64::from(pv.SectionOffset);
            // SAFETY: `sec_ref` is a live `SECTION_TYPE` object.
            let (cbase, csize, _) = match unsafe {
                view::map_view_in_space(
                    sec_ref.body(),
                    space,
                    0,
                    sec_offset,
                    pv.ViewSize as u64,
                    0,
                    PAGE_READWRITE,
                    nk_mm::vad::USER_PROBE_VA,
                )
            } {
                Ok(m) => m,
                Err(st) => return st,
            };
            let sec_id = {
                let mut st = STATE.lock();
                let id = st.next_section_id;
                st.next_section_id = st.next_section_id.wrapping_add(1).max(1);
                st.sections.push(AlpcSection {
                    id,
                    port_id: conn_id,
                    section: SendRef::from_obref(sec_ref),
                    offset: sec_offset,
                    size: csize as usize,
                    writable: true,
                    remote_view_base: 0,
                });
                id
            };
            pv.ViewBase = core::ptr::with_exposed_provenance_mut(cbase as usize);
            pv.ViewSize = csize as usize;
            view_tx = Some(ViewTransfer {
                section_id: sec_id,
                view_size: csize as usize,
            });
            mapped_client_view = Some((pv, sec_id, cbase));
        }
    }

    let cleanup_client_view = |mapped: Option<(PORT_VIEW, u64, u64)>| {
        if let Some((_, sec_id, cbase)) = mapped {
            let removed = {
                let mut st = STATE.lock();
                st.sections
                    .iter()
                    .position(|s| s.id == sec_id)
                    .map(|pos| st.sections.swap_remove(pos))
            };
            drop(removed);
            let _ = crate::svc::zw::ZwUnmapViewOfSection(
                (-1isize) as *mut c_void,
                core::ptr::with_exposed_provenance_mut(cbase as usize),
            );
        }
    };

    let (pid, tid) = current_ids();
    let waiter = WaiterEvent::new();
    let tok = WaiterEvent::token(&waiter);
    let sender_snap = capture_current_sender(conn_id);

    let (client_id, msg_id, ready_wake, old_pending) = {
        let mut st = STATE.lock();
        let (cid, mid, wake) =
            match st
                .engine
                .begin_connect(conn_id, pid, tid, conn_payload, view_tx, tok, 0, 0)
            {
                Ok(r) => r,
                Err(e) => {
                    drop(st);
                    drop(sender_snap);
                    cleanup_client_view(mapped_client_view);
                    return alpc_err(e);
                }
            };
        st.engine.set_impersonation_level(cid, qos_imp);
        if let Some((_, sec_id, _)) = mapped_client_view
            && let Some(sec) = st.sections.iter_mut().find(|s| s.id == sec_id)
        {
            // Key the section to the client communication port so it is
            // automatically reclaimed when the client port closes rather than
            // living for the lifetime of the server's listening port.
            sec.port_id = cid;
        }
        st.waiters.push((tok, waiter.clone()));
        let old = st.stage_pending_sender(mid.0, sender_snap);
        let rw = ReadyWake::prepare(&mut st, wake);
        (cid, mid, rw, old)
    };
    drop(old_pending);

    let client_obj = match alloc_port_object(client_id, None) {
        Ok(o) => o,
        Err(st) => {
            let (rb_wakes, dropped, dropped_pending) = {
                let mut lock = STATE.lock();
                lock.waiters.retain(|(t, _)| *t != tok);
                let _ = lock.engine.abandon_pending(msg_id);
                let dp = lock.take_pending_sender(msg_id.0);
                let (wakes, dropped) = lock.engine.remove_port(client_id);
                let rb = wakes
                    .into_iter()
                    .map(|w| ReadyWake::prepare(&mut lock, w))
                    .collect::<Vec<_>>();
                (rb, dropped, dp)
            };
            drop(dropped_pending);
            for ht in dropped {
                release_handle_transfer(ht);
            }
            remove_delivered_sender(msg_id.0);
            for rw in rb_wakes {
                rw.fire();
            }
            cleanup_client_view(mapped_client_view);
            return st;
        }
    };
    {
        let mut st = STATE.lock();
        st.ports
            .push((client_id, client_obj.body().expose_provenance()));
    }

    ready_wake.fire();
    let wst = waiter.wait_until(None, false, mode);
    let (outcome, abandoned, dropped_pending) = {
        let mut st = STATE.lock();
        st.waiters.retain(|(t, _)| *t != tok);
        if wst == STATUS_SUCCESS {
            (st.engine.take_reply(msg_id), false, None)
        } else {
            let dp = st.take_pending_sender(msg_id.0);
            (st.engine.abandon_pending(msg_id), true, dp)
        }
    };
    drop(dropped_pending);
    if abandoned {
        remove_delivered_sender(msg_id.0);
    }

    match outcome {
        Some(ReplyOutcome::Accepted { payload, .. }) => {
            if let Some((mut pv, sec_id, _)) = mapped_client_view {
                let remote_base = STATE
                    .read()
                    .sections
                    .iter()
                    .find(|s| s.id == sec_id)
                    .map_or(0u64, |s| s.remote_view_base);
                pv.ViewRemoteBase = core::ptr::with_exposed_provenance_mut(remote_base as usize);
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(client_view, pv, mode) };
            }
            if !connection_information.is_null() && !connection_information_length.is_null() {
                let copy = payload.len().min(conn_len);
                if copy > 0 {
                    // SAFETY: per the contract.
                    let _ = unsafe {
                        capture::copy_to_caller(connection_information, &payload[..copy], mode)
                    };
                }
                // SAFETY: per the contract.
                let _ = unsafe {
                    capture::write(connection_information_length, payload.len() as u32, mode)
                };
            }
            if !max_message_length.is_null() {
                let max_l = STATE
                    .read()
                    .engine
                    .basic_info(client_id)
                    .map(|i| i.3.min(u32::MAX as usize) as u32)
                    .unwrap_or(4096);
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(max_message_length, max_l, mode) };
            }
            let h = match open_port_handle(client_obj.body(), PORT_ALL_ACCESS, 0, mode) {
                Ok(h) => h,
                Err(st) => {
                    cleanup_client_view(mapped_client_view);
                    return st;
                }
            };
            // SAFETY: per the contract.
            if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
                let _ = handle::close_for(h, capture::handle_mode(mode));
                cleanup_client_view(mapped_client_view);
                return st;
            }
            STATUS_SUCCESS
        }
        Some(ReplyOutcome::Refused { .. }) => {
            cleanup_client_view(mapped_client_view);
            STATUS_PORT_CONNECTION_REFUSED
        }
        Some(ReplyOutcome::Canceled) => {
            cleanup_client_view(mapped_client_view);
            STATUS_CANCELLED
        }
        _ => {
            cleanup_client_view(mapped_client_view);
            STATUS_PORT_DISCONNECTED
        }
    }
}

/// `NtCreatePort` (5 args, 1 stack): legacy LPC connection port creation,
/// backed directly by [`NtAlpcCreatePort`].
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreatePort(
    port_handle: *mut *mut c_void,
    object_attributes: *const OBJECT_ATTRIBUTES,
    max_connection_info_length: u32,
    max_message_length: u32,
    _max_pool_usage: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let max_len = (usize::try_from(max_message_length).unwrap_or(256))
        .max(usize::try_from(max_connection_info_length).unwrap_or(0) + size_of::<PORT_MESSAGE>())
        .clamp(size_of::<PORT_MESSAGE>(), MAX_INLINE_MSG);
    // SAFETY: per the contract.
    let oa = match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(o) => o,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    unsafe { create_port_with_params(port_handle, oa, 0, max_len, mode) }
}

/// `NtRegisterThreadTerminatePort`: register `port_handle` to receive an
/// `LPC_CLIENT_DIED` notification when the current thread terminates.
pub extern "C" fn NtRegisterThreadTerminatePort(port_handle: *mut c_void) -> NTSTATUS {
    let mode = capture::mode();
    let (_port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let tid = crate::ke::pcr::current_thread().addr();
    let mut st = STATE.lock();
    st.terminate_ports.push((tid, port_id));
    STATUS_SUCCESS
}

/// Clean up any terminate ports registered by `thread_addr` on thread exit.
pub fn notify_thread_terminated(thread_addr: usize) {
    let mut st = STATE.lock();
    st.terminate_ports.retain(|&(t, _)| t != thread_addr);
    if st.terminate_ports.is_empty() {
        st.terminate_ports.shrink_to_fit();
    }
}

/// `NtSetDefaultHardErrorPort`: register the system default hard-error port
/// (called by `csrss.exe` during initialization).
pub extern "C" fn NtSetDefaultHardErrorPort(default_hard_error_port: *mut c_void) -> NTSTATUS {
    let mode = capture::mode();
    let (_port_obj, port_id) = match ref_port(default_hard_error_port, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let mut st = STATE.lock();
    st.hard_error_port = Some(port_id);
    STATUS_SUCCESS
}

/// `NtRequestWaitReplyPort` (3 args): legacy synchronous LPC request/reply.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtRequestWaitReplyPort(
    port_handle: *mut c_void,
    request_message: *const PORT_MESSAGE,
    reply_message: *mut PORT_MESSAGE,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtAlpcSendWaitReceivePort(
            port_handle,
            ALPC_MSGFLG_SYNC_REQUEST | ALPC_MSGFLG_LPC_MODE,
            request_message,
            core::ptr::null_mut(),
            reply_message,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null(),
        )
    }
}

/// `NtReplyWaitReceivePort` (4 args): legacy LPC server loop.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtReplyWaitReceivePort(
    port_handle: *mut c_void,
    port_context: *mut *mut c_void,
    reply_message: *const PORT_MESSAGE,
    receive_message: *mut PORT_MESSAGE,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtReplyWaitReceivePortEx(
            port_handle,
            port_context,
            reply_message,
            receive_message,
            core::ptr::null(),
        )
    }
}

/// `NtReplyWaitReceivePortEx` (5 args, 1 stack): legacy LPC server loop with
/// optional timeout.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtReplyWaitReceivePortEx(
    port_handle: *mut c_void,
    port_context: *mut *mut c_void,
    reply_message: *const PORT_MESSAGE,
    receive_message: *mut PORT_MESSAGE,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    if !reply_message.is_null() {
        // SAFETY: per the contract.
        let (hdr, payload) = match unsafe { capture_port_message(reply_message, mode) } {
            Ok(r) => r,
            Err(st) => return st,
        };
        let (pid, tid) = current_ids();
        let reply_sender = capture_current_sender(port_id);
        let reply_res = {
            let mut st = STATE.lock();
            match st.engine.send_reply(
                port_id,
                MessageId(hdr.MessageId),
                pid,
                tid,
                payload,
                None,
                None,
            ) {
                Ok(w) => {
                    let mut reply_sender = reply_sender;
                    if let Some(dp) = w.port {
                        reply_sender.dest_port = dp;
                    }
                    let old = st.stage_pending_sender(hdr.MessageId, reply_sender);
                    Ok((ReadyWake::prepare(&mut st, w), old))
                }
                Err(e) => {
                    drop(st);
                    drop(reply_sender);
                    Err(e)
                }
            }
        };
        let (rw, old_pending) = match reply_res {
            Ok(pair) => pair,
            Err(e) => {
                remove_delivered_sender_if_owned(port_id, hdr.MessageId);
                return alpc_err(e);
            }
        };
        drop(old_pending);
        remove_delivered_sender(hdr.MessageId);
        rw.fire();
    }
    if receive_message.is_null() {
        return STATUS_SUCCESS;
    }
    let mut msg = match wait_for_inbox_message(&port_obj, port_id, timeout_val, false, mode) {
        Ok(m) => m,
        Err(st) => return st,
    };
    if let Some(ht) = msg.handle {
        release_handle_transfer(ht);
    }
    release_handle_transfers(core::mem::take(&mut msg.extra_handles));
    // SAFETY: per the contract.
    let written = unsafe { write_port_message(receive_message, core::ptr::null_mut(), &msg, mode) };
    if let Err(st) = written {
        return st;
    }
    if !port_context.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe {
            capture::write(
                port_context,
                core::ptr::with_exposed_provenance_mut(msg.port_context),
                mode,
            )
        };
    }
    STATUS_SUCCESS
}

/// `NtListenPort` (2 args): legacy LPC listen — blocks on connection port
/// `port_handle` until an `LPC_CONNECTION_REQUEST` arrives and copies it into
/// `connection_request` (used by `lsass.exe` on `\SeLsaCommandPort`).
///
/// # Safety
/// `connection_request` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtListenPort(
    port_handle: *mut c_void,
    connection_request: *mut PORT_MESSAGE,
) -> NTSTATUS {
    let mode = capture::mode();
    if connection_request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    loop {
        let mut msg = match wait_for_inbox_message(&port_obj, port_id, None, false, mode) {
            Ok(m) => m,
            Err(st) => return st,
        };
        if let Some(ht) = msg.handle {
            release_handle_transfer(ht);
        }
        release_handle_transfers(core::mem::take(&mut msg.extra_handles));
        if msg.msg_type == nk_ntabi::alpc::LPC_CONNECTION_REQUEST {
            // SAFETY: per the contract.
            return match unsafe {
                write_port_message(connection_request, core::ptr::null_mut(), &msg, mode)
            } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            };
        }
    }
}

/// `NtAcceptConnectPort` (6 args, 2 stack): legacy LPC connection accept.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAcceptConnectPort(
    port_handle: *mut *mut c_void,
    port_context: *mut c_void,
    connection_request: *const PORT_MESSAGE,
    accept_connection: u8,
    _server_view: *mut PORT_VIEW,
    _client_view: *mut REMOTE_PORT_VIEW,
) -> NTSTATUS {
    let mode = capture::mode();
    if connection_request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let (hdr, reply_payload) = match unsafe { capture_port_message(connection_request, mode) } {
        Ok(r) => r,
        Err(st) => return st,
    };
    // Legacy `NtAcceptConnectPort` does not take the connection port handle;
    // search all live connection ports for `MessageId`.
    let mut result = Err(AlpcError::ReplyMismatch);
    let mut ready_wake = None;
    {
        let mut st = STATE.lock();
        let port_ids: Vec<PortId> = st.ports.iter().map(|&(pid, _)| pid).collect();
        for cid in port_ids {
            match st.engine.accept_connect(
                cid,
                MessageId(hdr.MessageId),
                accept_connection != 0,
                port_context.addr(),
                reply_payload.clone(),
                None,
                0,
                0,
            ) {
                Ok((srv, wake)) => {
                    ready_wake = Some(ReadyWake::prepare(&mut st, wake));
                    result = Ok(srv);
                    break;
                }
                Err(AlpcError::ReplyMismatch) => continue,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
    }
    let srv_opt = match result {
        Ok(s) => {
            remove_delivered_sender(hdr.MessageId);
            s
        }
        Err(e) => return alpc_err(e),
    };
    if let Some(srv_id) = srv_opt {
        let srv_obj = match alloc_port_object(srv_id, None) {
            Ok(o) => o,
            Err(st) => {
                if let Some(rw) = ready_wake {
                    rw.fire();
                }
                let (rb_wakes, dropped) = {
                    let mut lock = STATE.lock();
                    let (wakes, dropped) = lock.engine.remove_port(srv_id);
                    let rb = wakes
                        .into_iter()
                        .map(|w| ReadyWake::prepare(&mut lock, w))
                        .collect::<Vec<_>>();
                    (rb, dropped)
                };
                release_handle_transfers(dropped);
                for rw in rb_wakes {
                    rw.fire();
                }
                return st;
            }
        };
        {
            let mut st = STATE.lock();
            st.ports.push((srv_id, srv_obj.body().expose_provenance()));
        }
        let h = match open_port_handle(srv_obj.body(), PORT_ALL_ACCESS, 0, mode) {
            Ok(h) => h,
            Err(st) => {
                if let Some(rw) = ready_wake {
                    rw.fire();
                }
                return st;
            }
        };
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
            let _ = handle::close_for(h, capture::handle_mode(mode));
            if let Some(rw) = ready_wake {
                rw.fire();
            }
            return st;
        }
    }
    if let Some(rw) = ready_wake {
        rw.fire();
    }
    STATUS_SUCCESS
}

/// `NtCompleteConnectPort` (1 arg): legacy LPC completion (no-op once
/// `NtAcceptConnectPort` has woken the client).
pub extern "C" fn NtCompleteConnectPort(port_handle: *mut c_void) -> NTSTATUS {
    let mode = capture::mode();
    match ref_port(port_handle, mode) {
        Ok(_) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtSecureConnectPort` (9 args): legacy LPC connect with optional server SID
/// check. Delegates to [`NtConnectPort`].
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtSecureConnectPort(
    port_handle: *mut *mut c_void,
    port_name: *const UNICODE_STRING,
    security_qos: *const SECURITY_QUALITY_OF_SERVICE,
    client_view: *mut PORT_VIEW,
    _required_server_sid: *mut c_void,
    server_view: *mut REMOTE_PORT_VIEW,
    max_message_length: *mut u32,
    connection_information: *mut c_void,
    connection_information_length: *mut u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtConnectPort(
            port_handle,
            port_name,
            security_qos,
            client_view,
            server_view,
            max_message_length,
            connection_information.cast(),
            connection_information_length,
        )
    }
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

/// `LpcRequestPort`: send an asynchronous LPC datagram on a port object pointer.
///
/// # Safety
/// `port_object` is a live `AlpcPort` object body; `request_message` is a valid
/// kernel-mode `PORT_MESSAGE`.
pub unsafe extern "C" fn LpcRequestPort(
    port_object: *mut c_void,
    request_message: *const PORT_MESSAGE,
) -> NTSTATUS {
    if port_object.is_null() || request_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let h = match open_port_handle(
        port_object.cast(),
        PORT_ALL_ACCESS,
        0,
        nk_ntabi::io::KERNEL_MODE,
    ) {
        Ok(h) => h,
        Err(st) => return st,
    };
    let prev = crate::ke::thread::set_previous_mode(nk_ntabi::io::KERNEL_MODE);
    // SAFETY: `h` is a kernel handle opened above; `request_message` is kernel-mode.
    let st = unsafe {
        NtAlpcSendWaitReceivePort(
            h as *mut c_void,
            ALPC_MSGFLG_LPC_MODE,
            request_message,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null(),
        )
    };
    crate::ke::thread::set_previous_mode(prev);
    let _ = handle::close_for(h, nk_ob::handles::Mode::Kernel);
    st
}

/// `LpcSendWaitReceivePort`: kernel-mode LPC/ALPC send/receive directly on a
/// port object pointer.
///
/// # Safety
/// `port_object` is a live `AlpcPort` object body; message/length/timeout
/// pointers are valid kernel-mode pointers when non-null.
pub unsafe extern "C" fn LpcSendWaitReceivePort(
    port_object: *mut c_void,
    flags: u32,
    send_message: *const PORT_MESSAGE,
    receive_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    timeout: *const i64,
) -> NTSTATUS {
    if port_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let h = match open_port_handle(
        port_object.cast(),
        PORT_ALL_ACCESS,
        0,
        nk_ntabi::io::KERNEL_MODE,
    ) {
        Ok(h) => h,
        Err(st) => return st,
    };
    let prev = crate::ke::thread::set_previous_mode(nk_ntabi::io::KERNEL_MODE);
    // SAFETY: `h` is a kernel handle opened above; pointers are kernel-mode.
    let st = unsafe {
        NtAlpcSendWaitReceivePort(
            h as *mut c_void,
            flags | ALPC_MSGFLG_LPC_MODE,
            send_message,
            core::ptr::null_mut(),
            receive_message,
            buffer_length,
            core::ptr::null_mut(),
            timeout,
        )
    };
    crate::ke::thread::set_previous_mode(prev);
    let _ = handle::close_for(h, nk_ob::handles::Mode::Kernel);
    st
}

/// `NtCreateWaitablePort`: create a waitable LPC/ALPC connection port
/// (imported by `dwmredir.dll`; delegates to [`NtCreatePort`]).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreateWaitablePort(
    port_handle: *mut *mut c_void,
    object_attributes: *const OBJECT_ATTRIBUTES,
    max_connection_info_length: u32,
    max_message_length: u32,
    max_pool_usage: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtCreatePort(
            port_handle,
            object_attributes,
            max_connection_info_length,
            max_message_length,
            max_pool_usage,
        )
    }
}

/// `NtReplyPort`: send an LPC reply on `port_handle` (imported by
/// `dwmredir.dll`).
///
/// # Safety
/// `reply_message` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtReplyPort(
    port_handle: *mut c_void,
    reply_message: *const PORT_MESSAGE,
) -> NTSTATUS {
    // SAFETY: per the contract; `NtAlpcSendWaitReceivePort` with send-only.
    unsafe {
        NtAlpcSendWaitReceivePort(
            port_handle,
            ALPC_MSGFLG_LPC_MODE,
            reply_message,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null(),
        )
    }
}
