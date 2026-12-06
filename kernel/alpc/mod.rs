//! Kernel Advanced Local Procedure Call (ALPC) and legacy LPC subsystem.
//!
//! Backs `ALPC_PORT_TYPE` ("ALPC Port") objects on top of the parameterized
//! [`nk_alpc::Engine`], integrates with `kernel/io/completion.rs` for
//! `ntdll!TpAllocAlpcCompletion` (`AlpcAssociateCompletionPortInformation`),
//! and provides all 23 `NtAlpc*` and legacy `Nt*Port` / `Lpc*` services.
//!
//! Submodule layout:
//! - [`mod.rs`]: core port/state types, typed `Engine` metadata (`PortMeta`,
//!   `CapturedSender`, `WaiterEvent`), `DELIVERED_SENDERS`, and `deleted()`.
//! - [`port`]: port creation, connection lifecycle, disconnect, query/set info.
//! - [`msg`]: send/wait/receive core, cancel, message queries, impersonation.
//! - [`attr`]: message attributes, port sections, reserves, security contexts.
//! - [`lpc`]: legacy LPC wrappers delegated onto the shared ALPC cores.

#![warn(clippy::cast_possible_truncation)]
#![allow(non_snake_case)]

mod attr;
mod lpc;
mod msg;
mod port;

pub use attr::{AlpcGetMessageAttribute, AlpcInitializeMessageAttribute};
pub(crate) use attr::{
    alpc_create_port_section, alpc_create_resource_reserve, alpc_create_section_view,
    alpc_create_security_context, alpc_delete_port_section, alpc_delete_resource_reserve,
    alpc_delete_section_view, alpc_delete_security_context, alpc_revoke_security_context,
};
pub use lpc::{LpcRequestPort, LpcSendWaitReceivePort};
pub(crate) use lpc::{
    accept_connect_port, complete_connect_port, connect_port, create_port, create_waitable_port,
    listen_port, reply_port, reply_wait_receive_port, reply_wait_receive_port_ex,
    request_wait_reply_port, secure_connect_port,
};
pub(crate) use msg::{
    alpc_cancel_message, alpc_impersonate_client_container_of_port,
    alpc_impersonate_client_of_port, alpc_open_sender_process, alpc_open_sender_thread,
    alpc_query_information_message, alpc_send_wait_receive_port, send_wait_receive_kernel,
};
pub use port::notify_thread_terminated;
pub(crate) use port::{
    accept_kernel_connect, alpc_accept_connect_port, alpc_connect_port, alpc_connect_port_ex,
    alpc_create_port, alpc_disconnect_port, alpc_query_information, alpc_set_information,
    connect_kernel_port, create_kernel_port, register_thread_terminate_port,
    set_default_hard_error_port,
};

use crate::ex::pushlock::PushLock;
use crate::io::completion;
use crate::ke::wait;
use crate::ob::object::ObRef;
use crate::ob::{handle, object};
use crate::ps;
use crate::svc::capture::Requestor;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use nk_alpc::{AlpcError, Engine, HandleTransfer, PortId, RemovedPort, Wake};
use nk_ntabi::ke::{DISPATCHER_HEADER, KEVENT};
use nk_ntabi::ob::{Handle, OBJ_INHERIT};
use nk_ntabi::status::*;
use nk_ob::handles::Attributes;

pub(super) const PAGE_READWRITE: u32 = 0x04;
pub(super) const SECTION_MAP_WRITE: u32 = 0x0002;
pub(super) const MAX_ALPC_SECTION_SIZE: usize = 64 * 1024 * 1024;
pub(super) const MAX_INLINE_MSG: usize = 65536;
/// Maximum port sections allowed per port.
pub(super) const MAX_PORT_SECTIONS: usize = 1024;
/// Maximum un-replied datagram sender records retained per port.
const MAX_PORT_DATAGRAM_SENDERS: usize = 1024;
/// Maximum outstanding request-reply sender records retained per port so
/// abandoned or never-replied requests cannot grow memory or leak tokens
/// without bound.
const MAX_PORT_REQUEST_SENDERS: usize = 1024;
/// Maximum outstanding resource reserves allowed per port.
pub(super) const MAX_ALPC_RESERVES: usize = 1024;
/// Maximum security contexts allowed per port.
pub(super) const MAX_PORT_SEC_CTXS: usize = 1024;

pub(super) const PORT_CONNECT: u32 = 0x0001;
pub(super) const PORT_ALL_ACCESS: u32 = 0x001F_0001;

/// Kernel ALPC engine carrying typed per-port metadata, in-band send-time
/// sender captures, and refcounted synchronous waiter events.
pub(super) type KernelEngine = Engine<PortMeta, Option<CapturedSender>, Arc<WaiterEvent>>;
pub(super) type KernelMessage = nk_alpc::Message<Option<CapturedSender>>;
pub(super) type KernelWake = Wake<Arc<WaiterEvent>>;
pub(super) type KernelReplyOutcome = nk_alpc::ReplyOutcome<Option<CapturedSender>>;

/// Heap-allocated `KEVENT` owned via [`Arc`] so synchronous reply/connect
/// waiters can never suffer a use-after-free on timeout races.
pub(super) struct WaiterEvent {
    ev: UnsafeCell<KEVENT>,
}

// SAFETY: `KEVENT` synchronization is mediated by the kernel dispatcher lock.
unsafe impl Sync for WaiterEvent {}
// SAFETY: `KEVENT` can be signaled from any thread.
unsafe impl Send for WaiterEvent {}

impl WaiterEvent {
    pub(super) fn new() -> Arc<Self> {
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

    pub(super) fn signal(&self) {
        // SAFETY: `self.ev` is a live `KEVENT`.
        unsafe { wait::KeSetEvent(self.ev.get(), 0, 0) };
    }

    pub(super) fn wait_until(
        &self,
        timeout: Option<i64>,
        alertable: bool,
        mode: crate::svc::capture::PreviousMode,
    ) -> NTSTATUS {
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
    pub(super) ready: object::Opaque<KEVENT>,
    pub(super) id: PortId,
    pub(super) owner_pid: usize,
    owner_sid_len: u8,
    owner_sid: [u8; nk_se::SID_MAX_SIZE],
    /// Creator's effective token captured at port creation for evaluating
    /// `NtAlpcConnectPortEx`'s `ServerSecurityRequirements` DACL.
    creator_token: Option<ObRef<crate::se::token::TokenBody>>,
}

impl AlpcPort {
    /// Binary user SID of the token that created this port.
    pub(super) fn owner_sid(&self) -> &[u8] {
        &self.owner_sid[..usize::from(self.owner_sid_len)]
    }

    /// Evaluate a client's `ServerSecurityRequirements` security descriptor
    /// against this server port's creator token (`PORT_CONNECT` access check),
    /// matching Windows `NtAlpcConnectPortEx`.
    pub(super) fn satisfies_security_requirements(&self, sd: &crate::se::Copies) -> bool {
        let snap = self
            .creator_token
            .as_ref()
            .map(|t| t.snapshot())
            .unwrap_or_else(nk_se::token::Token::system);
        let outcome = nk_se::access::access_check(&nk_se::access::Request {
            token: &snap,
            impersonation_level: None,
            descriptor: &sd.parts(),
            desired: PORT_CONNECT,
            previously_granted: 0,
            mapping: nk_se::access::GenericMapping {
                read: 0x0002_0001,
                write: 0x0001_0001,
                execute: 0x0002_0000,
                all: PORT_ALL_ACCESS,
            },
            kernel_mode: false,
        });
        outcome.status == nk_se::access::Status::Success
    }
}

// SAFETY: `ALPC_PORT_TYPE` bodies are `AlpcPort` initialized before publication.
unsafe impl object::TypedBody for AlpcPort {
    const TYPE: &'static object::ObjectType = &object::ALPC_PORT_TYPE;
}

crate::define_right!(AlpcPort =>
    struct AlpcPortConnect = PORT_CONNECT;
);

// SAFETY: `AlpcPort` is NK-private; `ready` is wrapped in `Opaque<KEVENT>`
// (mutated exclusively via dispatcher raw pointers), and `id`/`owner_pid` are
// immutable after initialization.
unsafe impl object::SafeBody for AlpcPort {}

// SAFETY: `AlpcPort::deleted` acquires `STATE` and removes `port_id` (dropping
// its `PortMeta` and weak reference) before freeing the `AlpcPort` body.
unsafe impl object::WeakGuarded<AlpcState> for AlpcPort {}

impl AlpcPort {
    /// Signal this port's readiness event.
    pub(super) fn signal_ready(&self) {
        // SAFETY: `self.ready` is an initialized `KEVENT` inside `self`.
        unsafe { wait::KeSetEvent(self.ready.as_ptr(), 0, 0) };
    }

    /// Clear this port's readiness event.
    pub(super) fn clear_ready(&self) {
        // SAFETY: `self.ready` is an initialized `KEVENT` inside `self`.
        unsafe { wait::KeClearEvent(self.ready.as_ptr()) };
    }

    /// Wait on this port's readiness event with optional deadline and alertability.
    pub(super) fn wait_ready(
        &self,
        deadline: Option<i64>,
        alertable: bool,
        mode: crate::svc::capture::PreviousMode,
    ) -> NTSTATUS {
        // SAFETY: `self.ready` is an initialized `KEVENT` inside `self`.
        unsafe {
            wait::wait_as(
                Some(self.ready.as_ptr().cast::<DISPATCHER_HEADER>()),
                deadline,
                mode,
                alertable,
            ) as NTSTATUS
        }
    }
}

pub(super) struct AlpcSection {
    pub(super) id: u64,
    pub(super) section: ObRef,
    pub(super) offset: u64,
    pub(super) size: usize,
    pub(super) writable: bool,
    pub(super) remote_view_base: u64,
}

pub(super) struct SecCtx {
    pub(super) handle: usize,
    pub(super) token: Option<ObRef>,
    pub(super) impersonation_level: u32,
}

/// Kernel metadata owned directly by each [`nk_alpc::Engine`] port entry.
///
/// Returned by [`Engine::remove_port`] on port deletion so every `ObRef`
/// (sections, security contexts, IOCP, callback) drops outside `STATE.lock()`.
#[derive(Default)]
pub(super) struct PortMeta {
    /// Lock-witnessed weak reference to the live `AlpcPort` body (`None` until
    /// `bind_port_body` attaches it, dropped when removed in `deleted`).
    pub(super) body: Option<object::Weak<AlpcPort, AlpcState>>,
    /// Owned reference to the associated `IO_COMPLETION_TYPE` object, if any.
    pub(super) iocp_ref: Option<ObRef>,
    /// Owned reference to the associated `CALLBACK_TYPE` object, if any.
    pub(super) callback_ref: Option<ObRef>,
    /// Port sections created on this port (`NtAlpcCreatePortSection`).
    pub(super) sections: Vec<AlpcSection>,
    /// Resource reserves created on this port (`(reserve_id, message_size)`).
    pub(super) reserves: Vec<(usize, usize)>,
    /// Security contexts created on this port (`NtAlpcCreateSecurityContext`).
    pub(super) sec_ctxs: Vec<SecCtx>,
}

/// Authenticated sender identity snapshotted at **send** time on the sending
/// thread (preventing PID/TID reuse hazards and preserving effective
/// impersonation level).
pub(super) struct CapturedSender {
    pub(super) token: Option<ObRef>,
    pub(super) process: Option<ObRef>,
    pub(super) thread: Option<ObRef>,
    /// Effective impersonation ceiling of the sending thread: the thread's
    /// active impersonation level when impersonating, or `3` (`Delegation`)
    /// when acting under its primary token.
    pub(super) effective_level: u32,
}

/// Snapshot the sending thread's effective token, effective impersonation
/// level, `EPROCESS`, and `ETHREAD` right when a message is sent (outside
/// `STATE` and `DELIVERED_SENDERS`).
pub(super) fn capture_current_sender() -> CapturedSender {
    let cur_thread = crate::ke::thread::current();
    let cur_proc = ps::process::current_ptr();
    let (token, effective_level) = if !cur_thread.is_null() && !cur_proc.is_null() {
        let mut subject =
            core::mem::MaybeUninit::<nk_ntabi::se::SECURITY_SUBJECT_CONTEXT>::zeroed();
        // SAFETY: current thread and process are live.
        unsafe {
            crate::se::token::SeCaptureSubjectContext(subject.as_mut_ptr());
            let client = (*subject.as_ptr()).ClientToken;
            let primary = (*subject.as_ptr()).PrimaryToken;
            let (eff, level) = if !client.is_null() {
                (client, (*subject.as_ptr()).ImpersonationLevel.min(3))
            } else {
                (primary, 3u32)
            };
            let held = (!eff.is_null()).then(|| ObRef::new(eff.cast()));
            crate::se::token::SeReleaseSubjectContext(subject.as_mut_ptr());
            (held, level)
        }
    } else {
        (None, 0)
    };
    let process = (!cur_proc.is_null())
        // SAFETY: current process is live for the duration of this call.
        .then(|| unsafe { ObRef::new(cur_proc.cast()) });
    let thread = (!cur_thread.is_null())
        // SAFETY: current thread is live for the duration of this call.
        .then(|| unsafe { ObRef::new(cur_thread.cast()) });
    CapturedSender {
        token,
        process,
        thread,
        effective_level,
    }
}

/// Handle opened in the receiver's handle table from an ALPC handle attribute,
/// cached on [`DeliveredSender`] for `NtAlpcQueryInformationMessage(AlpcMessageHandleInformation)`.
#[derive(Clone, Copy)]
pub(super) struct DeliveredHandle {
    pub(super) handle: u64,
    pub(super) object_type: u32,
    pub(super) granted_access: u32,
}

/// Authenticated sender metadata recorded strictly on message delivery to
/// `receiving_port` (never trusted from caller-supplied `ClientId`).
struct DeliveredSender {
    receiving_port: PortId,
    /// Owning process PID that received this message (used to bind legacy
    /// `NtAcceptConnectPort` to the server process that received the
    /// `LPC_CONNECTION_REQUEST`).
    receiving_pid: usize,
    #[allow(dead_code)]
    pid: usize,
    #[allow(dead_code)]
    tid: usize,
    impersonation_level: u32,
    expects_reply: bool,
    sender_token: Option<ObRef>,
    sender_process: Option<ObRef>,
    sender_thread: Option<ObRef>,
    handles: Vec<DeliveredHandle>,
}

/// Snapshot returned from [`lookup_delivered_sender`] outside locks.
pub(super) struct SenderSnapshot {
    pub(super) impersonation_level: u32,
    pub(super) sender_token: Option<ObRef>,
    pub(super) sender_process: Option<ObRef>,
    pub(super) sender_thread: Option<ObRef>,
    pub(super) handles: Vec<DeliveredHandle>,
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
/// the sender identity captured at send time.
pub(super) fn record_delivered_sender(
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
        let (receiving_pid, _) = current_ids();
        tbl.entries.insert(
            msg_id,
            DeliveredSender {
                receiving_port,
                receiving_pid,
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
pub(super) fn remove_delivered_sender(msg_id: u32) {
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
pub(super) fn release_delivered_reply(caller_port: PortId, msg_id: u32) -> bool {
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
    let same_group = recv_port == caller_port
        || STATE
            .read()
            .engine
            .same_server_group(caller_port, recv_port);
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
/// simultaneously).
pub(super) fn remove_delivered_sender_if_owned(caller_port: PortId, msg_id: u32) {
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

/// Remove all sender records bound to `port_id` on port deletion without
/// allocating (pops one entry at a time and drops outside the lock).
fn purge_port_delivered_senders(port_id: PortId) {
    let mut queues = {
        let mut tbl = DELIVERED_SENDERS.lock();
        let q = tbl.ports.remove(&port_id);
        if tbl.ports.is_empty() {
            tbl.ports.clear();
        }
        q
    };
    if let Some(ref mut q) = queues {
        while let Some(k) = q.dgrams.pop_front().or_else(|| q.requests.pop_front()) {
            let removed = {
                let mut tbl = DELIVERED_SENDERS.lock();
                let r = tbl.entries.remove(&k);
                if tbl.entries.is_empty() {
                    tbl.entries.clear();
                }
                r
            };
            drop(removed);
        }
    }
}

/// Look up the receiving `Connection` port for a legacy `NtAcceptConnectPort`
/// call, requiring that `msg_id` was delivered to `caller_pid`.
pub(super) fn lookup_delivered_connect_port(msg_id: u32, caller_pid: usize) -> Option<PortId> {
    if msg_id == 0 {
        return None;
    }
    DELIVERED_SENDERS
        .read()
        .entries
        .get(&msg_id)
        .and_then(|d| (d.receiving_pid == caller_pid).then_some(d.receiving_port))
}

/// Look up an authenticated sender record for `msg_id` visible to `caller_port`.
/// Never holds `DELIVERED_SENDERS` and `STATE` simultaneously.
pub(super) fn lookup_delivered_sender(caller_port: PortId, msg_id: u32) -> Option<SenderSnapshot> {
    if msg_id == 0 {
        return None;
    }
    let (recv_port, snap) = {
        let tbl = DELIVERED_SENDERS.read();
        let d = tbl.entries.get(&msg_id)?;
        let tok = d.sender_token.as_ref().map(ObRef::clone_ref);
        let proc_ref = d.sender_process.as_ref().map(ObRef::clone_ref);
        let thr_ref = d.sender_thread.as_ref().map(ObRef::clone_ref);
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
pub(super) fn attach_delivered_handles(msg_id: u32, handles: Vec<DeliveredHandle>) {
    if msg_id == 0 || handles.is_empty() {
        return;
    }
    let mut tbl = DELIVERED_SENDERS.lock();
    if let Some(entry) = tbl.entries.get_mut(&msg_id) {
        entry.handles = handles;
    }
}

/// Map an NK kernel [`object::ObjectType`] to its Windows ALPC `ObjectTypeCode`.
pub(super) fn alpc_object_type_code(ty: *const object::ObjectType) -> u32 {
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

/// Release a vec of unconsumed `HandleTransfer`s.
pub(super) fn release_handle_transfers(handles: Vec<HandleTransfer>) {
    for ht in handles {
        release_handle_transfer(ht);
    }
}

/// Release the kernel object reference carried by an unconsumed `HandleTransfer`.
pub(super) fn release_handle_transfer(ht: HandleTransfer) {
    if ht.object_body != 0 {
        let body = core::ptr::with_exposed_provenance_mut::<u8>(ht.object_body);
        // SAFETY: `HandleTransfer::object_body` owns one reference from `capture_send_attrs`.
        unsafe { object::dereference(body) };
    }
}

/// Global ALPC state protected by [`STATE`].
///
/// Port bodies, sections, reserves, security contexts, IOCP/callback refs,
/// synchronous waiters, and in-flight sender identities all live inside
/// `engine: Engine<PortMeta, Option<CapturedSender>, Arc<WaiterEvent>>`.
pub(super) struct AlpcState {
    pub(super) engine: KernelEngine,
    pub(super) next_section_id: u64,
    pub(super) next_reserve_id: usize,
    pub(super) next_sec_id: usize,
    /// Per-thread terminate notification ports (`NtRegisterThreadTerminatePort`).
    pub(super) terminate_ports: Vec<(usize, PortId)>,
    /// System default hard-error port (`NtSetDefaultHardErrorPort`).
    pub(super) hard_error_port: Option<PortId>,
}

impl AlpcState {
    const fn new() -> Self {
        Self {
            engine: KernelEngine::new(),
            next_section_id: 1,
            next_reserve_id: 1,
            next_sec_id: 1,
            terminate_ports: Vec::new(),
            hard_error_port: None,
        }
    }

    pub(super) fn port_body(&self, id: PortId) -> Option<object::Weak<AlpcPort, AlpcState>> {
        self.engine.port_meta(id)?.body
    }

    pub(super) fn set_port_body(&mut self, id: PortId, body: object::Weak<AlpcPort, AlpcState>) {
        if let Some(meta) = self.engine.port_meta_mut(id) {
            meta.body = Some(body);
        }
    }
}

/// Global ALPC state lock. Never held across dispatcher waits, `KeSetEvent`,
/// `io::completion::post`, `ob::insert_named`, `mm::view`, or `SendRef`/`ObRef`
/// drops (see `doc/LOCKING.md`).
pub(super) static STATE: PushLock<AlpcState> = PushLock::ranked(
    crate::ex::pushlock::PassiveRank::AlpcState,
    AlpcState::new(),
);

pub(super) fn alpc_err(e: AlpcError) -> NTSTATUS {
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
pub(super) struct ReadyWake {
    port: Option<ObRef<AlpcPort>>,
    iocp: Option<(ObRef<completion::IoCompletion>, usize)>,
    callback: Option<(ObRef<crate::ex::callback::Callback>, usize)>,
    waiter: Option<Arc<WaiterEvent>>,
}

impl ReadyWake {
    pub(super) fn prepare(
        st: &crate::ex::pushlock::WriteGuard<'_, AlpcState>,
        wake: KernelWake,
    ) -> Self {
        let witness = st.witness();
        let port = wake
            .port
            .and_then(|pid| st.port_body(pid)?.upgrade(witness));
        let iocp = wake.iocp.and_then(|(body, key)| {
            if body == 0 {
                return None;
            }
            let ptr = core::ptr::with_exposed_provenance_mut::<completion::IoCompletion>(body);
            // SAFETY: `PortMeta::iocp_ref` keeps `ptr` referenced while under `STATE`.
            unsafe { Some((ObRef::new_typed(ptr), key)) }
        });
        let callback = wake.callback.and_then(|(body, ctx)| {
            if body == 0 {
                return None;
            }
            let ptr = core::ptr::with_exposed_provenance_mut::<crate::ex::callback::Callback>(body);
            // SAFETY: `PortMeta::callback_ref` keeps `ptr` referenced while under `STATE`.
            unsafe { Some((ObRef::new_typed(ptr), ctx)) }
        });
        Self {
            port,
            iocp,
            callback,
            waiter: wake.waiter,
        }
    }

    pub(super) fn fire(self) {
        if let Some(port) = self.port {
            port.signal_ready();
        }
        if let Some((iocp, key)) = self.iocp {
            let _ = iocp.post(key, 0, STATUS_SUCCESS, 0);
        }
        if let Some((cb, ctx)) = self.callback {
            // SAFETY: `cb` keeps the `CALLBACK_TYPE` object alive; `STATE` is dropped.
            unsafe {
                crate::ex::callback::ExNotifyCallback(
                    cb.as_ptr(),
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

/// Drain a removed port outside `STATE.lock()`: drop its `PortMeta` (sections,
/// security contexts, IOCP/callback refs), dropped senders/waiters, release
/// unconsumed transferred handles, and fire all prepared wakes.
pub(super) fn finish_removed_port(
    removed: RemovedPort<PortMeta, Option<CapturedSender>, Arc<WaiterEvent>>,
    ready_wakes: Vec<ReadyWake>,
) {
    drop(removed.meta);
    drop(removed.dropped_senders);
    drop(removed.dropped_waiters);
    release_handle_transfers(removed.dropped_handles);
    for rw in ready_wakes {
        rw.fire();
    }
}

/// Remove `port_id` from `STATE` and drain all owned references and wakes
/// cleanly outside `STATE.lock()`.
pub(super) fn rollback_port(port_id: PortId, pending_msg_id: Option<nk_alpc::MessageId>) {
    let (removed, ready_wakes, abandoned_outcome, abandoned_waiter) = {
        let mut st = STATE.lock();
        let (ao, aw) = match pending_msg_id {
            Some(mid) => st.engine.abandon_pending(mid),
            None => (None, None),
        };
        let mut rem = st.engine.remove_port(port_id);
        let wakes = core::mem::take(&mut rem.wakes);
        let ready = wakes
            .into_iter()
            .map(|w| ReadyWake::prepare(&st, w))
            .collect::<Vec<_>>();
        (rem, ready, ao, aw)
    };
    drop(abandoned_waiter);
    if let Some(nk_alpc::ReplyOutcome::Replied(m)) = abandoned_outcome {
        if let Some(ht) = m.handle {
            release_handle_transfer(ht);
        }
        release_handle_transfers(m.extra_handles);
        drop(m.sender);
    }
    if let Some(mid) = pending_msg_id {
        remove_delivered_sender(mid.0);
    }
    finish_removed_port(removed, ready_wakes);
}

/// Allocate and initialize an `ALPC_PORT_TYPE` object body bound to `port_id`.
pub(super) fn alloc_port_object(
    port_id: PortId,
    leaf_name: Option<&[u16]>,
) -> Result<ObRef<AlpcPort>, NTSTATUS> {
    let pid = ps::process::PsGetCurrentProcessId() as usize;
    let mut owner_sid = [0u8; nk_se::SID_MAX_SIZE];
    // Use the server process's primary token rather than any thread
    // impersonation token so an unprivileged server impersonating a client at
    // `SecurityIdentification` / `SecurityAnonymous` cannot spoof its identity.
    let creator_token = ps::process::CurrentProcess::get().and_then(|p| p.primary_token());
    let sid_src = creator_token
        .as_ref()
        .map(|tok| tok.token().user.sid.clone())
        .unwrap_or_else(|| nk_se::token::Token::system().user.sid);
    let sid_len = sid_src.len().min(nk_se::SID_MAX_SIZE);
    owner_sid[..sid_len].copy_from_slice(&sid_src[..sid_len]);
    let init = object::InitPinned::infallible(
        AlpcPort {
            ready: object::Opaque::zeroed(),
            id: port_id,
            owner_pid: pid,
            owner_sid_len: u8::try_from(sid_len).unwrap_or(0),
            owner_sid,
            creator_token,
        },
        |placed| {
            placed.init_event(|p| &p.ready, 0 /* NotificationEvent */, 0);
            Ok(())
        },
    );
    let held = match leaf_name {
        Some(n) if !n.is_empty() => object::create_named_in_place(n, init),
        _ => object::create_in_place(init),
    }
    .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    // SAFETY: `held` is a live `AlpcPort`.
    unsafe {
        // Assign default SD from the creator's effective token.
        let _ = crate::se::assign_default_sd(held.as_ptr().cast(), false);
    }
    Ok(held)
}

/// Register `ALPC_PORT_TYPE`'s delete procedure with the object manager.
pub fn register_object_types() {
    // SAFETY: called once during single-threaded early boot before concurrent ALPC port creation.
    unsafe {
        object::Kind::<AlpcPort>::new().register(object::TypeProcedures {
            delete: Some(deleted),
            ..Default::default()
        });
    }
}

/// `ALPC_PORT_TYPE` delete procedure: disconnect the port, remove it and all
/// per-port metadata from `Engine`, and release all kernel references and fire
/// wakes strictly outside `STATE.lock()`.
///
/// # Safety
/// `body` is a live `AlpcPort` with zero remaining references.
pub unsafe extern "C" fn deleted(body: *mut c_void) {
    let p = body.cast::<AlpcPort>();
    // SAFETY: exclusive access during object deletion; take `creator_token`
    // here so it drops cleanly below outside `STATE.lock()`.
    let (id, creator_token) = unsafe { ((*p).id, (*p).creator_token.take()) };

    let (removed, ready_wakes) = {
        let mut st = STATE.lock();
        st.terminate_ports.retain(|&(_, pid)| pid != id);
        if st.terminate_ports.is_empty() {
            st.terminate_ports.shrink_to_fit();
        }
        if st.hard_error_port == Some(id) {
            st.hard_error_port = None;
        }
        let mut rem = st.engine.remove_port(id);
        let wakes = core::mem::take(&mut rem.wakes);
        let mut ready = Vec::new();
        if ready.try_reserve_exact(wakes.len()).is_ok() {
            for w in wakes {
                ready.push(ReadyWake::prepare(&st, w));
            }
        } else {
            // OOM during teardown: fire only direct waiter/handle-free wakes
            // without panicking.
            for w in wakes {
                if w.waiter.is_some() && ready.try_reserve(1).is_ok() {
                    ready.push(ReadyWake::prepare(&st, w));
                }
            }
        }
        (rem, ready)
    };
    purge_port_delivered_senders(id);
    finish_removed_port(removed, ready_wakes);
    drop(creator_token);
}

pub(super) fn current_ids() -> (usize, usize) {
    (
        ps::process::PsGetCurrentProcessId() as usize,
        ps::process::PsGetCurrentThreadId() as usize,
    )
}

/// Reference an `ALPC_PORT_TYPE` handle requiring `PORT_CONNECT`.
pub(super) fn ref_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
) -> Result<(ObRef<AlpcPort>, PortId), NTSTATUS> {
    let held = handle::lookup::<AlpcPort, AlpcPortConnect>(port_handle, rq)?.into_inner();
    let id = held.id;
    Ok((held, id))
}

/// Maximum total `PORT_MESSAGE` + payload bytes for `port_id` (used as the
/// capacity bound when a legacy LPC receive omits an explicit `BufferLength`).
///
/// `Engine::basic_info`'s `max_message_len` stores the NT ABI `MaxMessageLength`
/// (total bytes including `size_of::<PORT_MESSAGE>()`).
pub(super) fn port_max_message_total(port_id: PortId) -> usize {
    STATE
        .read()
        .engine
        .basic_info(port_id)
        .map_or(0, |(_, _, _, max_total)| max_total)
}

pub(super) fn reserve_port_handle(
    rq: &Requestor<'_>,
    port: &ObRef<AlpcPort>,
    granted: u32,
    attrs: u32,
) -> Result<handle::PendingHandle, NTSTATUS> {
    let kernel_handle = handle::is_kernel_handle_open(rq, attrs);
    handle::PendingHandle::reserve_typed(
        port,
        granted,
        Attributes {
            inherit: (attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )
}
