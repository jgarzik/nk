//! Kernel Advanced Local Procedure Call (ALPC) and legacy LPC subsystem.
//!
//! Backs `ALPC_PORT_TYPE` ("ALPC Port") objects on top of the parameterized
//! [`crate::lib::alpc::Engine`], integrates with `kernel/io/completion.rs` for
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
//! - [`harderror`]: the default hard-error port and processes' exception ports.

#![allow(non_snake_case)]

mod attr;
mod clist;
pub(crate) mod exports;
pub(crate) mod harderror;
mod lpc;
mod msg;
mod port;
pub(crate) mod syscalls;

pub(crate) use msg::send_wait_receive_kernel;
pub(crate) use port::{
    accept_kernel_connect, connect_kernel_port, create_kernel_port, notify_thread_terminated,
};

use crate::executive::pushlock::PushLock;
use crate::io::completion;
use crate::kcore::wait;
use crate::object::object::ObRef;
use crate::object::{handle, object};
use crate::process;
use crate::syscall::capture::Requestor;

/// RAII kernel-owned ALPC/LPC port reference for kernel-internal servers and
/// clients (`\PowerPort`, `\SeRmCommandPort`, `\SeLsaCommandPort`).
///
/// Only constructible by [`create_kernel_port`], [`connect_kernel_port`], and
/// [`accept_kernel_connect`], so untrusted Ring 3 handles can never be passed
/// to kernel-mode ALPC helpers.
pub(crate) struct KernelPort {
    obj: ObRef<AlpcPort>,
}

impl KernelPort {
    pub(super) const fn new(obj: ObRef<AlpcPort>) -> Self {
        Self { obj }
    }

    pub(super) fn object(&self) -> &ObRef<AlpcPort> {
        &self.obj
    }

    pub(super) fn id(&self) -> PortId {
        self.obj.id
    }
}

impl Drop for KernelPort {
    fn drop(&mut self) {
        close_port(self.obj.id);
    }
}
use crate::lib::alpc::{AlpcError, Engine, PortId, RemovedPort, Wake};
use crate::lib::object::handles::Attributes;
use crate::rt::TryArc;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::ke::KSEMAPHORE;
use nk_ntabi::ob::{Handle, OBJ_INHERIT};
use nk_ntabi::status::*;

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

/// Owned kernel object reference transferred via `ALPC_MESSAGE_HANDLE_ATTRIBUTE`.
/// Non-`Copy` so dropping an unconsumed message releases the OB reference exactly once.
pub(super) struct OwnedTransfer {
    pub(super) object: ObRef,
    pub(super) object_type: u32,
    pub(super) granted_access: u32,
}

pub(super) type IocpTarget = (ObRef<completion::IoCompletion>, usize);
pub(super) type CallbackTarget = (ObRef<crate::executive::callback::Callback>, usize);

/// Kernel ALPC engine carrying typed per-port metadata, in-band send-time
/// sender captures, refcounted synchronous waiter events, owned handle
/// transfers, and owned IOCP/callback targets.
pub(super) type KernelEngine = Engine<
    PortMeta,
    Option<CapturedSender>,
    TryArc<WaiterEvent>,
    OwnedTransfer,
    IocpTarget,
    CallbackTarget,
>;
pub(super) type KernelMessage = crate::lib::alpc::Message<Option<CapturedSender>, OwnedTransfer>;
pub(super) type KernelWake = Wake<TryArc<WaiterEvent>, IocpTarget, CallbackTarget>;
pub(super) type KernelReplyOutcome =
    crate::lib::alpc::ReplyOutcome<Option<CapturedSender>, OwnedTransfer>;
pub(super) type KernelRemovedPort = RemovedPort<
    PortMeta,
    Option<CapturedSender>,
    TryArc<WaiterEvent>,
    OwnedTransfer,
    IocpTarget,
    CallbackTarget,
>;

/// Heap-allocated pinned [`ke::Event`] owned via [`TryArc`] so synchronous
/// reply/connect waiters can never suffer a use-after-free on timeout races
/// and fail with `STATUS_INSUFFICIENT_RESOURCES` on OOM instead of panicking.
pub(super) struct WaiterEvent {
    ev: core::pin::Pin<alloc::boxed::Box<crate::kcore::Event>>,
}

impl WaiterEvent {
    pub(super) fn try_new() -> Result<TryArc<Self>, NtError> {
        let ev = crate::kcore::Event::try_boxed(crate::kcore::EventKind::Notification, false)?;
        TryArc::try_new(Self { ev })
    }

    pub(super) fn signal(&self) {
        self.ev.as_ref().set();
    }

    pub(super) fn wait_until(
        &self,
        timeout: Option<i64>,
        alertable: bool,
        mode: crate::syscall::capture::PreviousMode,
    ) -> NTSTATUS {
        let deadline = timeout.map(|due| {
            if due == 0 {
                0
            } else {
                crate::lib::kcore::wait::deadline(due, crate::kcore::time::system_time())
            }
        });
        self.ev.as_ref().wait_as(deadline, mode, alertable) as NTSTATUS
    }
}

/// Body of an `ALPC_PORT_TYPE` ("ALPC Port") object.
#[repr(C)]
pub(crate) struct AlpcPort {
    /// What a wait on a handle of the port waits on; the first field, where
    /// `object::event::waitable_dispatcher` looks for it. A waitable port
    /// has a semaphore here, released once for each message queued to it: a
    /// satisfied wait takes one count and a receive takes none. Any other
    /// port has a notification event that is always set. An event is a
    /// semaphore's header without the limit, so the bytes of a semaphore
    /// hold either.
    waited: object::Opaque<[u8; size_of::<KSEMAPHORE>()]>,
    /// Set while the queue holds a message or the port is disconnected:
    /// what a receive waits on.
    ready: core::pin::Pin<alloc::boxed::Box<crate::kcore::Event>>,
    /// Whether the port was made with `ALPC_PORFLG_WAITABLE_PORT`.
    waitable: bool,
    pub(super) id: PortId,
    pub(super) owner_pid: usize,
    owner_sid_len: u8,
    owner_sid: [u8; crate::lib::security::SID_MAX_SIZE],
    /// Creator's effective token captured at port creation for evaluating
    /// `NtAlpcConnectPortEx`'s `ServerSecurityRequirements` DACL.
    creator_token: Option<ObRef<crate::security::token::TokenBody>>,
}

impl AlpcPort {
    /// Binary user SID of the token that created this port.
    pub(super) fn owner_sid(&self) -> &[u8] {
        &self.owner_sid[..usize::from(self.owner_sid_len)]
    }

    /// Evaluate a client's `ServerSecurityRequirements` security descriptor
    /// against this server port's creator token (`PORT_CONNECT` access check),
    /// matching Windows `NtAlpcConnectPortEx`.
    pub(super) fn satisfies_security_requirements(&self, sd: &crate::security::Copies) -> bool {
        let snap = self
            .creator_token
            .as_ref()
            .map(|t| t.snapshot())
            .unwrap_or_else(crate::lib::security::token::Token::system);
        server_meets(snap, &sd.parts())
    }
}

/// Whether a server whose token is `server` meets a client's
/// `ServerSecurityRequirements` (`NtAlpcConnectPortEx`): the descriptor's
/// DACL has to grant the token `PORT_CONNECT`.
///
/// The descriptor is the client's own, not one an object was given, so its
/// entries may still name generic rights; Windows 10 was measured to read
/// them as an ALPC port's: an entry granting `GENERIC_READ`,
/// `GENERIC_WRITE` or `GENERIC_ALL` is enough, one granting
/// `GENERIC_EXECUTE` is not.
pub(crate) fn server_meets(
    server: crate::lib::security::token::Token,
    requirements: &crate::lib::security::Parts<'_>,
) -> bool {
    const MAPPING: crate::lib::security::access::GenericMapping =
        crate::lib::security::access::GenericMapping {
            read: 0x0002_0001,
            write: 0x0001_0001,
            execute: 0x0002_0000,
            all: PORT_ALL_ACCESS,
        };
    let Ok(dacl) = requirements
        .dacl()
        .map(|dacl| mapped_acl(dacl, &MAPPING))
        .transpose()
    else {
        return false;
    };
    let Ok(judged) = crate::lib::security::Parts::try_from_slices(
        requirements.control(),
        requirements.owner(),
        requirements.group(),
        requirements.sacl(),
        dacl.as_deref(),
    ) else {
        return false;
    };
    let outcome =
        crate::lib::security::access::access_check(&crate::lib::security::access::Request {
            token: &server,
            impersonation_level: None,
            descriptor: &judged,
            desired: PORT_CONNECT,
            previously_granted: 0,
            mapping: MAPPING,
            kernel_mode: false,
        });
    outcome.status == crate::lib::security::access::Status::Success
}

/// A copy of the access control list `acl` in which no allow or deny entry
/// names a generic right: each is replaced by what `mapping` says it
/// stands for.
fn mapped_acl(
    acl: &[u8],
    mapping: &crate::lib::security::access::GenericMapping,
) -> Result<Vec<u8>, NtError> {
    /// The mask's place in an entry, after the entry's four-byte header.
    const MASK: core::ops::Range<usize> = 4..8;
    let mut copy = crate::rt::try_clone_slice(acl)?;
    // The entries follow the list's eight-byte header.
    let mut at = size_of::<u64>();
    for ace in crate::lib::security::acl::aces(acl) {
        if let Some((mask, _)) = ace.basic()
            && let Some(slot) = copy.get_mut(at + MASK.start..at + MASK.end)
        {
            let mapped = crate::lib::security::access::map_generic(mask, mapping);
            slot.copy_from_slice(&mapped.to_le_bytes());
        }
        at += ace.bytes.len();
    }
    Ok(copy)
}

// `waited` is where a dispatcher object has to be, and aligned as one.
const _: () = {
    assert!(core::mem::offset_of!(AlpcPort, waited) == 0);
    assert!(align_of::<AlpcPort>() >= align_of::<KSEMAPHORE>());
};

// SAFETY: `ALPC_PORT_TYPE` bodies are `AlpcPort` initialized before publication.
unsafe impl object::TypedBody for AlpcPort {
    const TYPE: &'static object::ObjectType = &object::ALPC_PORT_TYPE;
}

crate::define_right!(AlpcPort =>
    struct AlpcPortConnect = PORT_CONNECT;
);

// SAFETY: `AlpcPort` is NK-private; `waited` is wrapped in `Opaque`
// (mutated exclusively via dispatcher raw pointers), `ready` is a pinned
// event of its own, and the other fields are immutable after initialization.
unsafe impl object::SafeBody for AlpcPort {}

// SAFETY: `AlpcPort::deleted` acquires `STATE` and removes `port_id` (dropping
// its `PortMeta` and weak reference) before freeing the `AlpcPort` body.
unsafe impl object::WeakGuarded<AlpcState> for AlpcPort {}

impl AlpcPort {
    /// Signal this port's readiness event.
    pub(super) fn signal_ready(&self) {
        self.ready.as_ref().set();
    }

    /// Clear this port's readiness event.
    pub(super) fn clear_ready(&self) {
        self.ready.as_ref().clear();
    }

    /// Wake what waits for the port: a receive, and for a waitable port
    /// the waits on its handles, once for each message queued since this
    /// was last called. Takes `STATE` for a waitable port.
    pub(super) fn arrived(&self) {
        self.signal_ready();
        if !self.waitable {
            return;
        }
        let count = STATE.lock().take_arrivals(self.id);
        if let Ok(count @ 1..) = i32::try_from(count) {
            // SAFETY: a waitable port's `waited` is the semaphore
            // `alloc_port_object` initialised. One at its limit stays there.
            unsafe { wait::try_release_semaphore(self.waited.as_ptr().cast(), count) }.ok();
        }
    }

    /// Wait on this port's readiness event with optional deadline and alertability.
    pub(super) fn wait_ready(
        &self,
        deadline: Option<i64>,
        alertable: bool,
        mode: crate::syscall::capture::PreviousMode,
    ) -> NTSTATUS {
        self.ready.as_ref().wait_as(deadline, mode, alertable) as NTSTATUS
    }
}

pub(super) struct AlpcSection {
    pub(super) id: u64,
    pub(super) section: ObRef<crate::memory::section::Section>,
    pub(super) offset: u64,
    pub(super) size: usize,
    pub(super) writable: bool,
    pub(super) remote_view_base: u64,
}

pub(super) struct SecCtx {
    pub(super) handle: usize,
    pub(super) token: Option<ObRef<crate::security::token::TokenBody>>,
    pub(super) impersonation_level: u32,
}

/// Kernel metadata owned directly by each [`crate::lib::alpc::Engine`] port entry.
///
/// Returned by [`Engine::remove_port`] on port deletion so every `ObRef`
/// (sections, security contexts, IOCP, callback) drops outside `STATE.lock()`.
#[derive(Default)]
pub(super) struct PortMeta {
    /// Lock-witnessed weak reference to the live `AlpcPort` body (`None` until
    /// `bind_port_body` attaches it, dropped when removed in `deleted`).
    pub(super) body: Option<object::Weak<AlpcPort, AlpcState>>,
    /// Where that body is, for the close procedure, which is given the
    /// address and nothing it may read; zero until the body is attached.
    body_addr: usize,
    /// The engine's count of messages queued to the port, as it stood when
    /// a waitable port's semaphore was last released ([`AlpcPort::arrived`]).
    released: u32,
    /// Port sections created on this port (`NtAlpcCreatePortSection`).
    pub(super) sections: Vec<AlpcSection>,
    /// Active ALPC section views mapped through this port: `(view_base, owner_pid)`.
    pub(super) views: Vec<(u64, usize)>,
    /// Resource reserves created on this port (`(reserve_id, message_size)`).
    pub(super) reserves: Vec<(usize, usize)>,
    /// Security contexts created on this port (`NtAlpcCreateSecurityContext`).
    pub(super) sec_ctxs: Vec<SecCtx>,
    /// Optional completion list registered via `NtAlpcSetInformation` (class 6).
    completion_list: Option<alloc::boxed::Box<clist::CompletionList>>,
}

/// Authenticated sender identity snapshotted at **send** time on the sending
/// thread (preventing PID/TID reuse hazards and preserving effective
/// impersonation level).
pub(super) struct CapturedSender {
    pub(super) token: Option<ObRef<crate::security::token::TokenBody>>,
    pub(super) process: Option<ObRef<crate::process::process::Process>>,
    pub(super) thread: Option<ObRef<crate::kcore::thread::Thread>>,
    /// Effective impersonation ceiling of the sending thread: the thread's
    /// active impersonation level when impersonating, or `3` (`Delegation`)
    /// when acting under its primary token.
    pub(super) effective_level: u32,
    /// True when the sender attached an explicit `ALPC_MESSAGE_SECURITY_ATTRIBUTE`
    /// (`NtAlpcCreateSecurityContext` or inline QoS). On Windows 10, this both
    /// authorizes `NtAlpcImpersonateClientOfPort` regardless of port flags and
    /// populates `ALPC_MESSAGE_TOKEN_ATTRIBUTE` on receive.
    pub(super) has_security_attr: bool,
}

/// Snapshot the sending thread's effective token, effective impersonation
/// level, `EPROCESS`, and `ETHREAD` right when a message is sent (outside
/// `STATE` and `DELIVERED_SENDERS`).
pub(super) fn capture_current_sender() -> CapturedSender {
    let cur_thread = crate::kcore::thread::CurrentThread::get();
    let cur_proc = process::process::CurrentProcess::get();
    let (token, effective_level) = if cur_thread.is_some() && cur_proc.is_some() {
        let subject = crate::security::token::SubjectContext::capture();
        let level = subject.impersonation_level().map_or(3u32, |lvl| lvl.min(3));
        let held = subject.effective().cloned();
        (held, level)
    } else {
        (None, 0)
    };
    let process = cur_proc.map(|p| p.reference());
    let thread = cur_thread.map(|t| t.reference());
    CapturedSender {
        token,
        process,
        thread,
        effective_level,
        has_security_attr: false,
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
    has_security_attr: bool,
    expects_reply: bool,
    sender_token: Option<ObRef<crate::security::token::TokenBody>>,
    sender_process: Option<ObRef<crate::process::process::Process>>,
    sender_thread: Option<ObRef<crate::kcore::thread::Thread>>,
    handles: Vec<DeliveredHandle>,
}

/// Snapshot returned from [`lookup_delivered_sender`] outside locks.
pub(super) struct SenderSnapshot {
    pub(super) impersonation_level: u32,
    pub(super) has_security_attr: bool,
    pub(super) expects_reply: bool,
    pub(super) sender_token: Option<ObRef<crate::security::token::TokenBody>>,
    pub(super) sender_process: Option<ObRef<crate::process::process::Process>>,
    pub(super) sender_thread: Option<ObRef<crate::kcore::thread::Thread>>,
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
    crate::executive::pushlock::PassiveRank::AlpcDelivered,
    DeliveredSenderTable::new(),
);

/// Record an authenticated delivered message in [`DELIVERED_SENDERS`], using
/// the sender identity captured at send time and the current process as
/// `receiving_pid`.
pub(super) fn record_delivered_sender(
    receiving_port: PortId,
    msg_id: u32,
    pid: usize,
    tid: usize,
    impersonation_level: u32,
    expects_reply: bool,
    captured: Option<CapturedSender>,
) {
    let (receiving_pid, _) = current_ids();
    record_delivered_sender_with_pid(
        receiving_port,
        receiving_pid,
        msg_id,
        pid,
        tid,
        impersonation_level,
        expects_reply,
        captured,
    );
}

/// Insert into [`DELIVERED_SENDERS`] and return any evicted records so the
/// caller can drop their `ObRef`s outside any ALPC lock (`AlpcState` rank 14
/// strictly precedes `AlpcDelivered` rank 15).
#[allow(clippy::too_many_arguments)]
fn insert_delivered_sender_returning_evicted(
    receiving_port: PortId,
    receiving_pid: usize,
    msg_id: u32,
    pid: usize,
    tid: usize,
    impersonation_level: u32,
    expects_reply: bool,
    captured: Option<CapturedSender>,
) -> Vec<DeliveredSender> {
    let (sender_token, sender_process, sender_thread, has_security_attr) = match captured {
        Some(c) => (c.token, c.process, c.thread, c.has_security_attr),
        None => (None, None, None, false),
    };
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
            receiving_pid,
            pid,
            tid,
            impersonation_level,
            has_security_attr,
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
}

/// Remove a just-inserted `DeliveredSender` (on completion-list post rollback)
/// and reconstruct its [`CapturedSender`] without dropping any `ObRef` under lock.
fn take_delivered_sender_back(msg_id: u32) -> Option<CapturedSender> {
    let removed = DELIVERED_SENDERS.lock().remove_entry(msg_id)?;
    Some(CapturedSender {
        token: removed.sender_token,
        process: removed.sender_process,
        thread: removed.sender_thread,
        effective_level: removed.impersonation_level,
        has_security_attr: removed.has_security_attr,
    })
}

/// Record an authenticated delivered message in [`DELIVERED_SENDERS`] with an
/// explicit `receiving_pid`.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_delivered_sender_with_pid(
    receiving_port: PortId,
    receiving_pid: usize,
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
    let evicted = insert_delivered_sender_returning_evicted(
        receiving_port,
        receiving_pid,
        msg_id,
        pid,
        tid,
        impersonation_level,
        expects_reply,
        captured,
    );
    drop(evicted);
}

/// Number of live entries currently in [`DELIVERED_SENDERS`] (for selftest
/// leak checks).
#[cfg(feature = "selftest")]
#[allow(dead_code, reason = "used by user-hardening selftest")]
pub(crate) fn delivered_sender_count() -> usize {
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

/// Remove a sender record on a failed reply only if `msg_id` belongs to
/// `caller_port`'s server group (never holding `DELIVERED_SENDERS` and `STATE`
/// simultaneously).
pub(super) fn remove_delivered_sender_if_owned(caller_port: PortId, msg_id: u32) {
    if msg_id == 0 {
        return;
    }
    let Some(recv_port) = DELIVERED_SENDERS
        .read()
        .entries
        .get(&msg_id)
        .map(|d| d.receiving_port)
    else {
        return;
    };
    if !STATE
        .read()
        .engine
        .same_server_group(caller_port, recv_port)
    {
        return;
    }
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
///
/// Returns `STATUS_INVALID_MESSAGE` if `msg_id` is zero or unknown, and
/// `STATUS_ACCESS_DENIED` if `msg_id` belongs to a different port group.
pub(super) fn lookup_delivered_sender(
    caller_port: PortId,
    msg_id: u32,
) -> Result<SenderSnapshot, NtError> {
    if msg_id == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_MESSAGE));
    }
    let (recv_port, snap) = {
        let tbl = DELIVERED_SENDERS.read();
        let Some(d) = tbl.entries.get(&msg_id) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_MESSAGE));
        };
        let tok = d.sender_token.as_ref().map(ObRef::clone_ref);
        let proc_ref = d.sender_process.as_ref().map(ObRef::clone_ref);
        let thr_ref = d.sender_thread.as_ref().map(ObRef::clone_ref);
        (
            d.receiving_port,
            SenderSnapshot {
                impersonation_level: d.impersonation_level,
                has_security_attr: d.has_security_attr,
                expects_reply: d.expects_reply,
                sender_token: tok,
                sender_process: proc_ref,
                sender_thread: thr_ref,
                handles: d.handles.clone(),
            },
        )
    };
    if STATE
        .read()
        .engine
        .same_server_group(caller_port, recv_port)
    {
        Ok(snap)
    } else {
        drop(snap);
        Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED))
    }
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
pub(super) fn alpc_object_type_code(ty: &object::ObjectType) -> u32 {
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
    /// The port asked about a hard error of a process without an exception
    /// port. Registered once and never given up, even when its owner closes
    /// it: a closed port answers `STATUS_PORT_DISCONNECTED`.
    hard_error_port: Option<ObRef<AlpcPort>>,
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

    /// How many messages were queued to port `id` since this was last asked.
    fn take_arrivals(&mut self, id: PortId) -> u32 {
        let total = self.engine.arrivals(id);
        let Some(meta) = self.engine.port_meta_mut(id) else {
            return 0;
        };
        let new = total.wrapping_sub(meta.released);
        meta.released = total;
        new
    }

    pub(super) fn port_body(&self, id: PortId) -> Option<&object::Weak<AlpcPort, AlpcState>> {
        self.engine.port_meta(id)?.body.as_ref()
    }

    pub(super) fn set_port_body(
        &mut self,
        id: PortId,
        body: object::Weak<AlpcPort, AlpcState>,
        addr: usize,
    ) {
        if let Some(meta) = self.engine.port_meta_mut(id) {
            meta.body = Some(body);
            meta.body_addr = addr;
        }
    }

    /// The port whose body is at `addr`.
    fn port_at(&self, addr: usize) -> Option<PortId> {
        self.engine
            .ports_meta()
            .find(|(_, meta)| meta.body_addr == addr)
            .map(|(id, _)| id)
    }
}

/// Global ALPC state lock. Never held across dispatcher waits, `KeSetEvent`,
/// `io::completion::post`, `ob::insert_named`, `mm::view`, or `SendRef`/`ObRef`
/// drops (see `doc/LOCKING.md`).
pub(super) static STATE: PushLock<AlpcState> = PushLock::ranked(
    crate::executive::pushlock::PassiveRank::AlpcState,
    AlpcState::new(),
);

pub(super) fn alpc_err(e: AlpcError) -> NtError {
    match e {
        AlpcError::InvalidPort => nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE),
        AlpcError::Disconnected => nk_ntabi::nt_err!(STATUS_PORT_DISCONNECTED),
        AlpcError::PortClosed => nk_ntabi::nt_err!(STATUS_PORT_CLOSED),
        AlpcError::ConnectionRefused => nk_ntabi::nt_err!(STATUS_PORT_CONNECTION_REFUSED),
        AlpcError::LpcRequestsNotAllowed => nk_ntabi::nt_err!(STATUS_LPC_REQUESTS_NOT_ALLOWED),
        AlpcError::InvalidMessage => nk_ntabi::nt_err!(STATUS_INVALID_MESSAGE),
        AlpcError::RequestCanceled => nk_ntabi::nt_err!(STATUS_REQUEST_CANCELED),
        AlpcError::AccessDenied => nk_ntabi::nt_err!(STATUS_ACCESS_DENIED),
        AlpcError::MessageNotFound => nk_ntabi::nt_err!(STATUS_MESSAGE_NOT_FOUND),
        AlpcError::MessageTooLong => nk_ntabi::nt_err!(STATUS_PORT_MESSAGE_TOO_LONG),
        AlpcError::ReplyMismatch => nk_ntabi::nt_err!(STATUS_REPLY_MESSAGE_MISMATCH),
        AlpcError::NotFound => nk_ntabi::nt_err!(STATUS_NOT_FOUND),
        AlpcError::NoMemory | AlpcError::QuotaExceeded => {
            nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)
        }
        AlpcError::AlreadySet => nk_ntabi::nt_err!(STATUS_PORT_ALREADY_SET),
    }
}

/// Prepared wake notifications with live object references safe to fire after
/// dropping `STATE`.
///
/// Implements [`Drop`] so prepared wakes always fire on every exit path (even
/// early `?` returns), and signals local waiters/ports/IOCPs **before**
/// invoking any driver callback so an SEH unwind inside a callback can never
/// strand a synchronous ALPC waiter.
#[must_use = "ReadyWake fires on drop; call fire() explicitly or let it drop outside STATE"]
pub(super) struct ReadyWake {
    port: Option<ObRef<AlpcPort>>,
    iocp: Option<(ObRef<completion::IoCompletion>, usize)>,
    iocp_apc: usize,
    iocp_count: usize,
    iocp_inbox_extra: bool,
    deferred_drops: Vec<DeliveredSender>,
    deferred_senders: Vec<CapturedSender>,
    callback: Option<(ObRef<crate::executive::callback::Callback>, usize)>,
    waiter: Option<TryArc<WaiterEvent>>,
}

impl ReadyWake {
    pub(super) fn prepare(
        st: &mut crate::executive::pushlock::WriteGuard<'_, AlpcState>,
        wake: KernelWake,
    ) -> Self {
        let mut deferred_drops = Vec::new();
        let mut deferred_senders = Vec::new();
        let mut cl_delivered = 0usize;
        let mut wake_port = wake.port;
        let mut iocp = wake.iocp;
        let mut iocp_apc = 0usize;
        let mut iocp_count = usize::from(iocp.is_some());
        let mut iocp_inbox_extra = false;

        if let Some(dst_port) = wake.port {
            let cl_owner_pid = st
                .engine
                .port_meta(dst_port)
                .and_then(|m| m.completion_list.as_ref())
                .and_then(|cl| (!cl.rundown).then_some(cl.owner_pid));
            if let Some(receiving_pid) = cl_owner_pid {
                loop {
                    let eligible = match (
                        st.engine.peek_inbox_front(dst_port),
                        st.engine
                            .port_meta(dst_port)
                            .and_then(|m| m.completion_list.as_ref()),
                    ) {
                        (Some(front), Some(cl)) => clist::can_deliver_front(cl, front),
                        _ => false,
                    };
                    if !eligible {
                        break;
                    }
                    let Ok(Some(mut msg)) = st.engine.try_receive(dst_port) else {
                        break;
                    };
                    let token_ids = msg
                        .sender
                        .as_ref()
                        .filter(|s| s.has_security_attr)
                        .and_then(|s| s.token.as_ref())
                        .map(|tok| {
                            let snap = tok.snapshot();
                            (snap.token_id, snap.authentication_id, snap.modified_id)
                        });
                    let is_notice = matches!(
                        msg.msg_type & 0xFF,
                        nk_ntabi::alpc::LPC_CANCELED
                            | nk_ntabi::alpc::LPC_PORT_CLOSED
                            | nk_ntabi::alpc::LPC_CLIENT_DIED
                            | nk_ntabi::alpc::LPC_LOST_REPLY
                            | nk_ntabi::alpc::LPC_UNREGISTER_PROCESS
                    );
                    let mut installed_sender = false;
                    let mut unused_cap = None;
                    if !is_notice && msg.id.0 != 0 && msg.client_pid != 0 {
                        // Install into `DELIVERED_SENDERS` (rank 15 > `AlpcState`
                        // rank 14) BEFORE publishing `Header.State` into user
                        // memory so a concurrent consumer never observes a
                        // missing sender record or leaks a stale one after reply.
                        let evicted = insert_delivered_sender_returning_evicted(
                            dst_port,
                            receiving_pid,
                            msg.id.0,
                            msg.client_pid,
                            msg.client_tid,
                            msg.impersonation_level,
                            msg.expects_reply,
                            msg.sender.take(),
                        );
                        if !evicted.is_empty() && deferred_drops.try_reserve(evicted.len()).is_ok()
                        {
                            deferred_drops.extend(evicted);
                        } else {
                            let _ = evicted;
                        }
                        installed_sender = true;
                    } else {
                        unused_cap = msg.sender.take();
                    }

                    let posted = st
                        .engine
                        .port_meta(dst_port)
                        .and_then(|m| m.completion_list.as_ref())
                        .is_some_and(|cl| clist::try_deliver_front(cl, &msg, token_ids));
                    if !posted {
                        if installed_sender {
                            msg.sender = take_delivered_sender_back(msg.id.0);
                        } else {
                            msg.sender = unused_cap;
                        }
                        st.engine.requeue_front(dst_port, msg);
                        break;
                    }
                    if let Some(cap) = unused_cap
                        && deferred_senders.try_reserve(1).is_ok()
                    {
                        deferred_senders.push(cap);
                    }
                    cl_delivered += 1;
                }
                if cl_delivered > 0 {
                    if iocp.is_none() {
                        iocp = st.engine.port_iocp(dst_port).cloned();
                    }
                    iocp_apc = nk_ntabi::alpc::ALPC_COMPLETION_LIST_PACKET;
                    iocp_count = cl_delivered;
                    if st.engine.inbox_len(dst_port) == 0 {
                        wake_port = None;
                    } else {
                        iocp_inbox_extra = true;
                    }
                }
            }
        }

        let witness = st.witness();
        let port = wake_port.and_then(|pid| {
            let body = st.port_body(pid)?;
            // SAFETY: `body` lives in `STATE`'s port metadata table and is
            // unlinked in `port::deleted` under `STATE` before freeing.
            unsafe { body.upgrade(witness) }
        });
        Self {
            port,
            iocp,
            iocp_apc,
            iocp_count,
            iocp_inbox_extra,
            deferred_drops,
            deferred_senders,
            callback: wake.callback,
            waiter: wake.waiter,
        }
    }

    fn fire_inner(&mut self) {
        drop(core::mem::take(&mut self.deferred_drops));
        drop(core::mem::take(&mut self.deferred_senders));
        if let Some(ev) = self.waiter.take() {
            ev.signal();
        }
        if let Some(port) = self.port.take() {
            port.arrived();
        }
        if let Some((iocp, key)) = self.iocp.take() {
            for _ in 0..self.iocp_count.max(1) {
                let _ = iocp.post(key, self.iocp_apc, STATUS_SUCCESS, 0);
            }
            if self.iocp_inbox_extra {
                let _ = iocp.post(key, 0, STATUS_SUCCESS, 0);
            }
        }
        if let Some((cb, ctx)) = self.callback.take() {
            crate::executive::callback::notify(&cb, ctx, 0);
        }
    }

    pub(super) fn fire(mut self) {
        self.fire_inner();
    }
}

impl Drop for ReadyWake {
    fn drop(&mut self) {
        self.fire_inner();
    }
}

/// Drain a removed port outside `STATE.lock()`: drop its `PortMeta` (sections,
/// security contexts), IOCP/callback refs, dropped senders/waiters/handles,
/// and fire all prepared wakes.
pub(super) fn finish_removed_port(removed: KernelRemovedPort, ready_wakes: Vec<ReadyWake>) {
    drop(removed);
    for rw in ready_wakes {
        rw.fire();
    }
}

/// Remove `port_id` from `STATE` and drain all owned references and wakes
/// cleanly outside `STATE.lock()`.
pub(super) fn rollback_port(port_id: PortId, pending_msg_id: Option<crate::lib::alpc::MessageId>) {
    let (removed, ready_wakes, abandoned) = {
        let mut st = STATE.lock();
        let ab = pending_msg_id.map(|mid| st.engine.abandon_pending(mid));
        let mut rem = st.engine.remove_port(port_id);
        let wakes = core::mem::take(&mut rem.wakes);
        let ready = wakes
            .into_iter()
            .map(|w| ReadyWake::prepare(&mut st, w))
            .collect::<Vec<_>>();
        (rem, ready, ab)
    };
    drop(abandoned);
    if let Some(mid) = pending_msg_id {
        remove_delivered_sender(mid.0);
    }
    finish_removed_port(removed, ready_wakes);
}

/// Allocate and initialize an `ALPC_PORT_TYPE` object body bound to `port_id`.
/// `waitable` is whether the port's attributes carry
/// `ALPC_PORFLG_WAITABLE_PORT`, which Windows honours on a connection port
/// and on a client's port, and not on a server's communication port.
pub(super) fn alloc_port_object(
    port_id: PortId,
    leaf_name: Option<&[u16]>,
    waitable: bool,
) -> Result<ObRef<AlpcPort>, NtError> {
    let pid = process::process::current_pid();
    let mut owner_sid = [0u8; crate::lib::security::SID_MAX_SIZE];
    // Use the server process's primary token rather than any thread
    // impersonation token so an unprivileged server impersonating a client at
    // `SecurityIdentification` / `SecurityAnonymous` cannot spoof its identity.
    let creator_token = process::process::CurrentProcess::get().and_then(|p| p.primary_token());
    let sid_src = creator_token
        .as_ref()
        .map(|tok| tok.token().user.sid.clone())
        .unwrap_or_else(|| crate::lib::security::token::Token::system().user.sid);
    let sid_len = sid_src.len().min(crate::lib::security::SID_MAX_SIZE);
    owner_sid[..sid_len].copy_from_slice(&sid_src[..sid_len]);
    let ready = crate::kcore::Event::try_boxed(crate::kcore::EventKind::Notification, false)?;
    let init = object::InitPinned::infallible(
        AlpcPort {
            waited: object::Opaque::zeroed(),
            ready,
            waitable,
            id: port_id,
            owner_pid: pid,
            owner_sid_len: u8::try_from(sid_len).unwrap_or(0),
            owner_sid,
            creator_token,
        },
        |placed| {
            let waited = placed.get().waited.as_ptr();
            if waitable {
                // SAFETY: `waited` is aligned storage for a semaphore in
                // the body, which is at its final address and not yet
                // published, so nothing else points at it.
                wait::init_semaphore(unsafe { &mut *waited.cast() }, 0, i32::MAX);
            } else {
                let always = crate::kcore::EventKind::Notification;
                // SAFETY: as above; an event fits in a semaphore's bytes.
                unsafe { wait::init_event_raw(waited.cast(), always, true) };
            }
            Ok(())
        },
    );
    let held = match leaf_name {
        Some(n) if !n.is_empty() => object::create_named_in_place(n, init),
        _ => object::create_in_place(init),
    }
    .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    // SAFETY: `held` is a live `AlpcPort`.
    unsafe {
        // Assign default SD from the creator's effective token.
        let _ = crate::security::assign_default_sd(held.as_ptr().cast(), false);
    }
    Ok(held)
}

/// Register `ALPC_PORT_TYPE`'s close and delete procedures with the object
/// manager.
pub(crate) fn register_object_types() {
    // SAFETY: called once during single-threaded early boot before concurrent ALPC port creation.
    unsafe {
        object::Kind::<AlpcPort>::new().register(object::TypeProcedures {
            close: Some(closing),
            delete: Some(deleted),
            ..Default::default()
        });
    }
}

/// Close port `port_id` (last-handle close / kernel-port drop) and wake what
/// that lets go, dropping drained handles/senders/waiters outside `STATE`.
pub(super) fn close_port(port_id: PortId) {
    let (wakes, dropped_handles, dropped_senders, dropped_waiters) = {
        let mut st = STATE.lock();
        let closed = st.engine.close_port(port_id);
        let ready = closed
            .wakes
            .into_iter()
            .map(|w| ReadyWake::prepare(&mut st, w))
            .collect::<Vec<_>>();
        (
            ready,
            closed.dropped_handles,
            closed.dropped_senders,
            closed.dropped_waiters,
        )
    };
    drop(dropped_senders);
    drop(dropped_handles);
    drop(dropped_waiters);
    for rw in wakes {
        rw.fire();
    }
}

/// `ALPC_PORT_TYPE` close procedure: a port is torn down when its last handle
/// closes, as on Windows, not when its last reference goes. A client waiting
/// for the port to answer a connection or a request holds a reference to it,
/// and so would keep a port whose server has exited alive, and wait for it for
/// ever.
///
/// # Safety
/// The object manager's call for a handle of an `AlpcPort` that is closing.
/// `object` is only compared, never read: the port is the one `STATE`
/// knows at that address.
pub(crate) unsafe extern "C" fn closing(
    _process: *mut c_void,
    object: *mut c_void,
    _process_handle_count: usize,
    system_handle_count: usize,
) {
    if system_handle_count != 1 {
        return;
    }
    let port = STATE.read().port_at(object.addr());
    if let Some(port_id) = port {
        close_port(port_id);
    }
}

/// `ALPC_PORT_TYPE` delete procedure: disconnect the port, remove it and all
/// per-port metadata from `Engine`, and release all kernel references and fire
/// wakes strictly outside `STATE.lock()`.
///
/// # Safety
/// `body` is a live `AlpcPort` with zero remaining references.
pub(crate) unsafe extern "C" fn deleted(body: *mut c_void) {
    // SAFETY: the object manager gives up the body here and frees its bytes
    // without dropping them, so what the body owns is moved out to be
    // dropped; nothing waits on a port without a reference to it.
    let AlpcPort {
        id,
        ready,
        creator_token,
        ..
    } = unsafe { body.cast::<AlpcPort>().read() };

    let (removed, ready_wakes) = {
        let mut st = STATE.lock();
        st.terminate_ports.retain(|&(_, pid)| pid != id);
        if st.terminate_ports.is_empty() {
            st.terminate_ports.shrink_to_fit();
        }
        let mut rem = st.engine.remove_port(id);
        let wakes = core::mem::take(&mut rem.wakes);
        let mut ready = Vec::new();
        if ready.try_reserve_exact(wakes.len()).is_ok() {
            for w in wakes {
                ready.push(ReadyWake::prepare(&mut st, w));
            }
        } else {
            // OOM during teardown: fire only direct waiter/handle-free wakes
            // without panicking.
            for w in wakes {
                if w.waiter.is_some() && ready.try_reserve(1).is_ok() {
                    ready.push(ReadyWake::prepare(&mut st, w));
                }
            }
        }
        (rem, ready)
    };
    purge_port_delivered_senders(id);
    finish_removed_port(removed, ready_wakes);
    drop(creator_token);
    drop(ready);
}

pub(super) fn current_ids() -> (usize, usize) {
    (
        process::process::current_pid(),
        process::process::current_tid(),
    )
}

/// Reference an `ALPC_PORT_TYPE` handle requiring `PORT_CONNECT`.
pub(super) fn ref_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
) -> Result<(ObRef<AlpcPort>, PortId), NtError> {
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
) -> Result<handle::PendingHandle, NtError> {
    let kernel_handle = handle::is_kernel_handle_open(rq, attrs);
    handle::PendingHandle::reserve_typed(
        port,
        granted,
        Attributes::inheritable((attrs & OBJ_INHERIT) != 0),
        kernel_handle,
    )
}
