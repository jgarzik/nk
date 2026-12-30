//! Pure, host-testable ALPC port and message routing engine.
//!
//! Models Windows 10 ALPC ports without kernel locks or blocking primitives:
//! - Connection ports (`NtAlpcCreatePort`) accept incoming connection requests
//!   and receive messages from all accepted client communication ports.
//! - Server communication ports (`NtAlpcAcceptConnectPort`) pair 1:1 with
//!   client communication ports (`NtAlpcConnectPort(Ex)` / `NtConnectPort`)
//!   and carry the server's opaque `port_context`.
//! - Synchronous requests register a pending reply slot indexed by `MessageId`;
//!   replies, disconnects, and `NtAlpcCancelMessage` resolve the slot cleanly.
//!
//! [`Engine`] is parameterized over three caller-defined metadata types so the
//! kernel can store typed port state (`P`), send-time captured sender identity
//! (`S`), and refcounted waiter events (`W`) directly inside the engine instead
//! of maintaining parallel shadow tables:
//! - `P`: per-port metadata owned by each [`PortState`] and returned on
//!   [`Engine::remove_port`] so kernel references drop outside the engine lock.
//! - `S`: per-message sender payload carried in-band through inbox and reply
//!   queues and returned on cancellation/removal.
//! - `W`: synchronous waiter handle moved into [`Wake::waiter`] upon reply,
//!   cancel, or disconnect (or returned on [`Engine::abandon_pending`]).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod completion_list;

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use nk_ntabi::alpc::{
    ALPC_PORFLG_ALLOW_IMPERSONATION, ALPC_PORFLG_ALLOW_LPC_REQUESTS, LPC_CANCELED,
    LPC_CONNECTION_REPLY, LPC_CONNECTION_REQUEST, LPC_CONTINUATION_REQUIRED, LPC_DATAGRAM,
    LPC_KERNELMODE_MESSAGE, LPC_PORT_CLOSED, LPC_REPLY, LPC_REQUEST,
};

/// How a listening connection port was created (`NtAlpcCreatePort` vs
/// `NtCreatePort` / `NtCreateWaitablePort`).
///
/// Determines whether requests and connection requests carry
/// `LPC_CONTINUATION_REQUIRED` (`0x2001` / `0x200a` on ALPC, `0x0001` /
/// `0x000a` on legacy LPC) and whether `ServerComm` sends require
/// `ALPC_PORFLG_ALLOW_LPC_REQUESTS` on the client port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    Alpc,
    Lpc,
}

/// Outcome of [`Engine::cancel_message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// Queued message was canceled in place (`STATUS_SUCCESS`).
    Canceled,
    /// Receiver canceled a message it currently holds; `LPC_CANCELED` was
    /// queued to the requester (`STATUS_PENDING`).
    Pending,
    /// Sender attempted to cancel a message already retrieved by the receiver
    /// (`STATUS_MESSAGE_RETRIEVED`).
    Retrieved,
}

/// Kernel-assigned metadata returned by [`Engine::send_message`] for optional
/// `ALPC_CONTEXT_ATTR` writeback on asynchronous sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendInfo {
    pub msg_id: MessageId,
    pub callback_id: u32,
    pub sequence: u32,
    pub port_context: usize,
}

/// Bounded count of accepted connection-request IDs kept as tombstones so
/// reusing an accepted connect `MessageId` fails with `STATUS_ACCESS_DENIED`.
const MAX_ACCEPTED_CONNECTS: usize = 512;
/// Bounded count of `Canceled` request tombstones retained per engine so
/// servers that never release abandoned messages cannot grow memory without
/// bound.
const MAX_CANCELED_SLOTS: usize = 2048;

/// Unique non-zero identifier for an ALPC port inside the [`Engine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortId(pub u64);

/// Unique non-zero message ID assigned to every sent ALPC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(pub u32);

/// Connection lifecycle of a client communication port (`PortRole::ClientComm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    /// Connection request queued; server has not yet accepted or refused.
    Connecting,
    /// Accepted by server; paired with `ServerComm` port id.
    Connected(PortId),
    /// Connection refused by server (`accept = false`).
    Refused,
}

/// Role of a port in the ALPC topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortRole {
    /// Listening connection port (named or unnamed).
    Connection,
    /// Server-side communication port created by `NtAlpcAcceptConnectPort`.
    ServerComm {
        conn: PortId,
        peer: PortId,
        port_context: usize,
    },
    /// Client-side communication port created by `NtAlpcConnectPort(Ex)`.
    ClientComm { conn: PortId, state: ClientState },
}

/// Optional view attribute attached to a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewTransfer {
    pub section_id: u64,
    pub view_size: usize,
}

/// Default per-port inbox message count limit.
pub const DEFAULT_MAX_INBOX_MESSAGES: usize = 256;
/// Default per-port cumulative queued payload byte limit (1 MiB).
pub const DEFAULT_MAX_INBOX_BYTES: usize = 1024 * 1024;
/// Default impersonation level (`SecurityImpersonation`).
pub const SECURITY_IMPERSONATION: u32 = 2;

/// Optional handle transfer metadata attached to a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleTransfer {
    /// Raw kernel object pointer (referenced by sender until received or dropped).
    pub object_body: usize,
    pub object_type: u32,
    /// Validated access mask capped by the sender handle's granted rights.
    pub granted_access: u32,
}

/// A queued ALPC message carrying caller-defined sender metadata `S` and
/// handle-transfer payload `H`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message<S = (), H = HandleTransfer> {
    pub id: MessageId,
    pub msg_type: u16,
    pub data_info_offset: u16,
    pub client_pid: usize,
    pub client_tid: usize,
    pub callback_id: usize,
    pub port_context: usize,
    pub message_context: usize,
    pub sequence: u32,
    /// Permitted impersonation level for this message (clamped by sender's QoS
    /// and effective thread impersonation level).
    pub impersonation_level: u32,
    /// Port that originated this message (used for sender queries / reply routing).
    pub source_port: PortId,
    /// Reply target if this message expects a reply.
    pub expects_reply: bool,
    pub payload: Vec<u8>,
    pub view: Option<ViewTransfer>,
    pub handle: Option<H>,
    /// Additional handles beyond `handle` for indirect multi-handle transfers
    /// (`ALPC_HANDLEFLG_DUPLICATE_INDIRECT`). Empty (zero-alloc) for normal messages.
    pub extra_handles: Vec<H>,
    /// In-band authenticated sender metadata captured at send time.
    pub sender: S,
}

/// Outcome of a synchronous reply or connection wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyOutcome<S = (), H = HandleTransfer> {
    /// Reply arrived with message data.
    Replied(Message<S, H>),
    /// Connection was accepted (`server_comm` created) with optional reply payload.
    Accepted {
        server_comm: PortId,
        payload: Vec<u8>,
        view: Option<ViewTransfer>,
    },
    /// Connection was refused by the server with optional reply payload.
    Refused { payload: Vec<u8> },
    /// Peer port disconnected or was closed before replying.
    Disconnected,
    /// Message was canceled by `NtAlpcCancelMessage`.
    Canceled,
}

/// Errors returned by [`Engine`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlpcError {
    InvalidPort,
    Disconnected,
    /// Port's last handle closed while a receive was active (`STATUS_PORT_CLOSED`).
    PortClosed,
    /// Async connection refused (`STATUS_PORT_CONNECTION_REFUSED`).
    ConnectionRefused,
    /// Send disallowed on port in its current state (`STATUS_LPC_REQUESTS_NOT_ALLOWED`).
    LpcRequestsNotAllowed,
    /// `MessageId` does not name an active message held by caller (`STATUS_INVALID_MESSAGE`).
    InvalidMessage,
    /// Held message was canceled, or requester timed out/closed (`STATUS_REQUEST_CANCELED`).
    RequestCanceled,
    /// `MessageId` is held by another port or is an already-accepted connect (`STATUS_ACCESS_DENIED`).
    AccessDenied,
    /// Zero `MessageId` passed to `NtAlpcCancelMessage` (`STATUS_MESSAGE_NOT_FOUND`).
    MessageNotFound,
    MessageTooLong,
    ReplyMismatch,
    NotFound,
    NoMemory,
    QuotaExceeded,
    /// The port has a completion port already.
    AlreadySet,
}

/// Per-port state inside [`Engine`].
struct PortState<P, S, H, I, C> {
    id: PortId,
    role: PortRole,
    kind: PortKind,
    flags: u32,
    max_message_len: usize,
    max_inbox_messages: usize,
    max_inbox_bytes: usize,
    queued_bytes: usize,
    impersonation_level: u32,
    sequence_no: u32,
    /// Creation time (100 ns FILETIME) of the owning process, carried as the
    /// 8-byte payload of `LPC_PORT_CLOSED`.
    owner_create_time: i64,
    /// Server session ID and process ID recorded on `Connection` ports for
    /// `NtAlpcQueryInformation(AlpcServerSessionInformation)` (class 12).
    server_session_id: u32,
    server_pid: u32,
    disconnected: bool,
    /// True once the port's last handle has closed (`close_port` / `remove_port`).
    closed: bool,
    /// Incoming messages queued for receivers on this port.
    inbox: VecDeque<Message<S, H>>,
    /// Associated IOCP target (e.g. `(ObRef<IoCompletion>, completion_key)`).
    iocp: Option<I>,
    /// Associated kernel callback target (e.g. `(ObRef<Callback>, context)`).
    callback: Option<C>,
    /// Bounded tombstone queue of accepted connection-request IDs on this
    /// `Connection` port so reusing an accepted connect `MessageId` returns
    /// `AlpcError::AccessDenied` and frees automatically when the port deletes.
    accepted_connects: VecDeque<MessageId>,
    /// Caller-owned per-port metadata (e.g. port body, sections, security contexts).
    meta: P,
}

/// Lifecycle phase of a tracked reply/continuation/connect slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotPhase {
    /// Queued in `holder_port`'s inbox (not yet dequeued by `try_receive`).
    Queued,
    /// Dequeued by `holder_port`; `holder_port` (or its server group) owns the
    /// message until it continues, replies/releases, or cancels.
    Held,
    /// Requester timed out/closed or receiver canceled the held message. The
    /// holder's first reply/release consumes the slot and returns
    /// `AlpcError::RequestCanceled`; a second cancel returns `RequestCanceled`.
    Canceled,
    /// Synchronous wait resolved with `outcome: Some(...)`; waiting for
    /// [`Engine::take_reply`].
    Resolved,
}

/// A pending request, continuation, or connection tracked for ownership and reply.
struct PendingSlot<S, W, H> {
    id: MessageId,
    /// Peer port that sent this hop and receives the reply or continuation.
    other_port: PortId,
    /// Port that currently holds (or has queued in its inbox) this message.
    holder_port: PortId,
    /// Whether this is a connection request (`NtAlpcConnectPort`).
    is_connect: bool,
    /// Whether `other_port` has a synchronous thread waiting on `waiter`.
    is_sync: bool,
    phase: SlotPhase,
    /// Synchronous waiter handle moved into [`Wake::waiter`] upon resolution,
    /// or `None` for an asynchronous request.
    waiter: Option<W>,
    /// Sender's `ALPC_CONTEXT_ATTR.MessageContext` to echo on async replies.
    message_context: usize,
    /// Kernel-assigned `CallbackId` echoed on replies and cancellations.
    callback_id: usize,
    /// Completed outcome once resolved (`None` while still pending).
    outcome: Option<ReplyOutcome<S, H>>,
}

/// Resources drained by [`Engine::close_port`] so the caller drops kernel
/// references and fires wakes strictly outside the engine lock.
pub struct ClosedPort<W = (), H = HandleTransfer, S = (), I = (usize, usize), C = (usize, usize)> {
    pub wakes: Vec<Wake<W, I, C>>,
    pub dropped_handles: Vec<H>,
    pub dropped_senders: Vec<S>,
    pub dropped_waiters: Vec<W>,
}

/// Resources returned by [`Engine::abandon_pending`] so the caller drops
/// kernel references outside the engine lock.
pub struct AbandonedPending<S = (), W = (), H = HandleTransfer> {
    pub outcome: Option<ReplyOutcome<S, H>>,
    pub waiter: Option<W>,
    pub dropped_handles: Vec<H>,
    pub dropped_senders: Vec<S>,
}

/// A notification the kernel should deliver after dropping the engine lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wake<W = (), I = (usize, usize), C = (usize, usize)> {
    /// Port whose waitable event / IOCP should be signaled, if any.
    pub port: Option<PortId>,
    /// Associated IOCP target if the destination port has one.
    pub iocp: Option<I>,
    /// Associated kernel callback target if the destination port has one
    /// (`AlpcRegisterCallbackInformation`).
    pub callback: Option<C>,
    /// Synchronous waiter handle of a resolved pending slot.
    pub waiter: Option<W>,
}

impl<W, I, C> Wake<W, I, C> {
    pub const fn none() -> Self {
        Self {
            port: None,
            iocp: None,
            callback: None,
            waiter: None,
        }
    }
}

/// Resources drained by [`Engine::remove_port`] so the caller can drop all
/// kernel object references and fire wakes outside the engine lock.
pub struct RemovedPort<
    P = (),
    S = (),
    W = (),
    H = HandleTransfer,
    I = (usize, usize),
    C = (usize, usize),
> {
    pub meta: Option<P>,
    pub wakes: Vec<Wake<W, I, C>>,
    pub dropped_handles: Vec<H>,
    pub dropped_senders: Vec<S>,
    pub dropped_waiters: Vec<W>,
    pub dropped_iocp: Option<I>,
    pub dropped_callback: Option<C>,
}

/// Return type of [`Engine::begin_connect`].
pub type ConnectResult<W, I, C> = Result<(PortId, MessageId, Wake<W, I, C>), AlpcError>;

/// Return type of [`Engine::accept_connect`] and [`Engine::accept_connect_any`].
pub type AcceptResult<W, I, C> = Result<(Option<PortId>, Wake<W, I, C>), AlpcError>;

/// Pure ALPC state machine parameterized over per-port metadata `P`,
/// per-message sender payload `S`, synchronous waiter handle `W`, transferred
/// handle payload `H`, IOCP target `I`, and callback target `C`.
pub struct Engine<
    P = (),
    S = (),
    W = (),
    H = HandleTransfer,
    I = (usize, usize),
    C = (usize, usize),
> {
    next_port: u64,
    next_msg: u32,
    next_callback: u32,
    ports: Vec<PortState<P, S, H, I, C>>,
    pending: Vec<PendingSlot<S, W, H>>,
}

impl<P: Default, S: Default, W, H, I: Clone, C: Clone> Default for Engine<P, S, W, H, I, C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: Default, S: Default, W, H, I: Clone, C: Clone> Engine<P, S, W, H, I, C> {
    pub const fn new() -> Self {
        Self {
            next_port: 1,
            next_msg: 1,
            next_callback: 1,
            ports: Vec::new(),
            pending: Vec::new(),
        }
    }

    fn alloc_port_id(&mut self) -> PortId {
        let id = PortId(self.next_port);
        self.next_port = self.next_port.wrapping_add(1).max(1);
        id
    }

    fn alloc_msg_id(&mut self) -> MessageId {
        let id = MessageId(self.next_msg);
        self.next_msg = self.next_msg.wrapping_add(1).max(1);
        id
    }

    fn alloc_callback_id(&mut self) -> u32 {
        let id = self.next_callback;
        self.next_callback = self.next_callback.wrapping_add(1).max(1);
        id
    }

    fn record_accepted_connect(&mut self, conn_port: PortId, msg_id: MessageId) {
        if let Some(c) = self.port_mut(conn_port) {
            if c.accepted_connects.len() >= MAX_ACCEPTED_CONNECTS {
                c.accepted_connects.pop_front();
            }
            if c.accepted_connects.try_reserve(1).is_ok() {
                c.accepted_connects.push_back(msg_id);
            }
        }
    }

    fn is_accepted_connect(&self, msg_id: MessageId) -> bool {
        self.ports
            .iter()
            .any(|p| p.accepted_connects.contains(&msg_id))
    }

    fn enforce_canceled_slot_cap(&mut self) {
        let canceled_count = self
            .pending
            .iter()
            .filter(|s| s.phase == SlotPhase::Canceled)
            .count();
        if canceled_count > MAX_CANCELED_SLOTS
            && let Some(idx) = self
                .pending
                .iter()
                .position(|s| s.phase == SlotPhase::Canceled)
        {
            self.pending.swap_remove(idx);
        }
    }

    /// Convert a queued message in `holder_port`'s inbox into `LPC_CANCELED`
    /// in place, clearing its payload/view/handles/sender while preserving
    /// `id`, `callback_id`, `client_pid`, `client_tid`, `port_context`, and
    /// `message_context`.
    fn convert_inbox_to_canceled(
        &mut self,
        holder_port: PortId,
        msg_id: MessageId,
        dropped_handles: &mut Vec<H>,
        dropped_senders: &mut Vec<S>,
    ) {
        let Some(p) = self.port_mut(holder_port) else {
            return;
        };
        let Some(m) = p.inbox.iter_mut().find(|m| m.id == msg_id) else {
            return;
        };
        p.queued_bytes = p.queued_bytes.saturating_sub(m.payload.len());
        m.msg_type = LPC_CANCELED;
        m.payload.clear();
        m.expects_reply = false;
        m.view = None;
        if let Some(h) = m.handle.take()
            && dropped_handles.try_reserve(1).is_ok()
        {
            dropped_handles.push(h);
        }
        let extra = core::mem::take(&mut m.extra_handles);
        if dropped_handles.try_reserve(extra.len()).is_ok() {
            dropped_handles.extend(extra);
        }
        let sender = core::mem::take(&mut m.sender);
        if dropped_senders.try_reserve(1).is_ok() {
            dropped_senders.push(sender);
        }
    }

    /// Resolve the inbox destination `(port_id, port_context)` for delivering
    /// a reply, continuation, or notice to `target_port`. Messages targeting a
    /// `ServerComm` arrive at its listening `Connection` port carrying
    /// `ServerComm`'s `port_context`.
    fn resolve_delivery_target(&self, target_port: PortId) -> Option<(PortId, usize)> {
        let p = self.port(target_port)?;
        match p.role {
            PortRole::ServerComm {
                conn, port_context, ..
            } => Some((conn, port_context)),
            _ => Some((target_port, 0)),
        }
    }

    fn port(&self, id: PortId) -> Option<&PortState<P, S, H, I, C>> {
        self.ports.iter().find(|p| p.id == id)
    }

    fn port_mut(&mut self, id: PortId) -> Option<&mut PortState<P, S, H, I, C>> {
        self.ports.iter_mut().find(|p| p.id == id)
    }

    /// Borrow the caller metadata `P` stored on `id`.
    pub fn port_meta(&self, id: PortId) -> Option<&P> {
        self.port(id).map(|p| &p.meta)
    }

    /// Mutably borrow the caller metadata `P` stored on `id`.
    pub fn port_meta_mut(&mut self, id: PortId) -> Option<&mut P> {
        self.port_mut(id).map(|p| &mut p.meta)
    }

    /// Iterate over all live `(PortId, &P)` pairs.
    pub fn ports_meta(&self) -> impl Iterator<Item = (PortId, &P)> {
        self.ports.iter().map(|p| (p.id, &p.meta))
    }

    /// Create a listening ALPC connection port (`NtAlpcCreatePort`).
    pub fn create_connection_port(
        &mut self,
        flags: u32,
        max_message_len: usize,
    ) -> Result<PortId, AlpcError> {
        self.create_connection_port_with_kind(flags, max_message_len, PortKind::Alpc)
    }

    /// Create a listening connection port with explicit [`PortKind`]
    /// (`PortKind::Alpc` for `NtAlpcCreatePort`, `PortKind::Lpc` for
    /// `NtCreatePort` / `NtCreateWaitablePort`).
    pub fn create_connection_port_with_kind(
        &mut self,
        flags: u32,
        max_message_len: usize,
        kind: PortKind,
    ) -> Result<PortId, AlpcError> {
        self.create_connection_port_full(
            flags,
            max_message_len,
            DEFAULT_MAX_INBOX_MESSAGES,
            DEFAULT_MAX_INBOX_BYTES,
            kind,
        )
    }

    /// Create a listening ALPC connection port with explicit inbox limits.
    pub fn create_connection_port_with_limits(
        &mut self,
        flags: u32,
        max_message_len: usize,
        max_inbox_messages: usize,
        max_inbox_bytes: usize,
    ) -> Result<PortId, AlpcError> {
        self.create_connection_port_full(
            flags,
            max_message_len,
            max_inbox_messages,
            max_inbox_bytes,
            PortKind::Alpc,
        )
    }

    fn create_connection_port_full(
        &mut self,
        flags: u32,
        max_message_len: usize,
        max_inbox_messages: usize,
        max_inbox_bytes: usize,
        kind: PortKind,
    ) -> Result<PortId, AlpcError> {
        let id = self.alloc_port_id();
        self.ports.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
        let eff_max = if max_message_len == 0 {
            65536
        } else {
            max_message_len
        };
        self.ports.push(PortState {
            id,
            role: PortRole::Connection,
            kind,
            flags,
            max_message_len: eff_max,
            max_inbox_messages: max_inbox_messages.max(1),
            max_inbox_bytes: max_inbox_bytes.max(eff_max),
            queued_bytes: 0,
            impersonation_level: SECURITY_IMPERSONATION,
            sequence_no: 0,
            owner_create_time: 0,
            server_session_id: 0,
            server_pid: 0,
            disconnected: false,
            closed: false,
            inbox: VecDeque::new(),
            iocp: None,
            callback: None,
            accepted_connects: VecDeque::new(),
            meta: P::default(),
        });
        Ok(id)
    }

    /// Return whether `port_id` belongs to an ALPC or legacy LPC port group.
    pub fn port_kind(&self, port_id: PortId) -> PortKind {
        self.port(port_id).map_or(PortKind::Alpc, |p| p.kind)
    }

    /// Return whether a server port (`Connection` or `ServerComm`) allows
    /// client impersonation (`NtAlpcImpersonateClientOfPort` /
    /// `NtImpersonateClientOfPort`) without a per-message
    /// `ALPC_MESSAGE_SECURITY_ATTRIBUTE`.
    ///
    /// Measured on Windows 10 19045.2006:
    /// - Legacy `NtCreatePort` (`PortKind::Lpc`) permits impersonation on both
    ///   `Connection` and `ServerComm` ports.
    /// - On ALPC `Connection` ports, the connection port must have been created
    ///   with `ALPC_PORFLG_ALLOW_IMPERSONATION`.
    /// - On ALPC `ServerComm` ports, the paired `ClientComm` port must have
    ///   consented via `ALPC_PORFLG_ALLOW_IMPERSONATION` at connect time.
    pub fn allows_impersonation(&self, port_id: PortId) -> bool {
        let Some(p) = self.port(port_id) else {
            return false;
        };
        match p.role {
            PortRole::Connection => {
                p.kind == PortKind::Lpc || (p.flags & ALPC_PORFLG_ALLOW_IMPERSONATION) != 0
            }
            PortRole::ServerComm { conn, peer, .. } => {
                let conn_lpc = self.port(conn).is_some_and(|c| c.kind == PortKind::Lpc);
                let peer_allows = self
                    .port(peer)
                    .is_some_and(|c| (c.flags & ALPC_PORFLG_ALLOW_IMPERSONATION) != 0);
                conn_lpc || peer_allows
            }
            PortRole::ClientComm { .. } => false,
        }
    }

    /// Record the owning process's creation time (100 ns FILETIME) on
    /// `port_id` for `LPC_PORT_CLOSED` payloads.
    pub fn set_owner_create_time(&mut self, port_id: PortId, create_time: i64) {
        if let Some(p) = self.port_mut(port_id) {
            p.owner_create_time = create_time;
        }
    }

    /// Record the listening server's `(session_id, process_id)` on a
    /// `Connection` port for `AlpcServerSessionInformation` (class 12).
    pub fn set_server_session(&mut self, port_id: PortId, session_id: u32, pid: u32) {
        if let Some(p) = self.port_mut(port_id) {
            p.server_session_id = session_id;
            p.server_pid = pid;
        }
    }

    /// Return the server's `(session_id, process_id)` for `port_id` (resolving
    /// through `Connection` for `ServerComm` and `ClientComm` ports).
    pub fn server_session_info(&self, port_id: PortId) -> Result<(u32, u32), AlpcError> {
        let p = self.port(port_id).ok_or(AlpcError::InvalidPort)?;
        let conn_id = match p.role {
            PortRole::Connection => port_id,
            PortRole::ServerComm { conn, .. } | PortRole::ClientComm { conn, .. } => conn,
        };
        let c = self.port(conn_id).ok_or(AlpcError::Disconnected)?;
        Ok((c.server_session_id, c.server_pid))
    }

    /// Update mutable port attributes via `NtAlpcSetInformation` class 1
    /// (`AlpcPortInformation`).
    ///
    /// Updates `max_message_len` and `impersonation_level` without enabling
    /// `ALPC_PORFLG_ALLOW_IMPERSONATION` retroactively (verified on Windows 10).
    pub fn set_port_attributes(
        &mut self,
        port_id: PortId,
        max_message_len: usize,
        impersonation_level: u32,
    ) -> Result<(), AlpcError> {
        let p = self.port_mut(port_id).ok_or(AlpcError::InvalidPort)?;
        if max_message_len > 0 {
            p.max_message_len = max_message_len;
            if p.max_inbox_bytes < max_message_len {
                p.max_inbox_bytes = max_message_len;
            }
        }
        p.impersonation_level = impersonation_level.min(3);
        Ok(())
    }

    /// Return the kernel-assigned `CallbackId` of a pending request or connect.
    pub fn pending_callback_id(&self, msg_id: MessageId) -> u32 {
        self.pending
            .iter()
            .find(|s| s.id == msg_id)
            .map_or(0, |s| u32::try_from(s.callback_id).unwrap_or(u32::MAX))
    }

    /// Set the permitted client impersonation level for `port_id` (clamped to `0..=3`).
    pub fn set_impersonation_level(&mut self, port_id: PortId, level: u32) {
        if let Some(p) = self.port_mut(port_id) {
            p.impersonation_level = level.min(3);
        }
    }

    /// Override the impersonation level recorded on a queued message (used when
    /// the sender attached an `ALPC_MESSAGE_SECURITY_ATTRIBUTE` context).
    pub fn set_message_impersonation(&mut self, port_id: PortId, id: MessageId, level: u32) {
        if let Some(p) = self.port_mut(port_id)
            && let Some(m) = p.inbox.iter_mut().rev().find(|m| m.id == id)
        {
            m.impersonation_level = level.min(3);
        }
    }

    /// Mark a queued message as sent by a kernel-mode caller: its receiver
    /// sees `LPC_KERNELMODE_MESSAGE` in the message's type, which is how a
    /// Windows server tells a driver's request from a process's.
    pub fn mark_kernel_mode(&mut self, port_id: PortId, id: MessageId) {
        if let Some(p) = self.port_mut(port_id)
            && let Some(m) = p.inbox.iter_mut().rev().find(|m| m.id == id)
        {
            m.msg_type |= LPC_KERNELMODE_MESSAGE;
        }
    }

    /// Whether `port_id` has been marked disconnected.
    pub fn is_disconnected(&self, port_id: PortId) -> bool {
        self.port(port_id).is_none_or(|p| p.disconnected)
    }

    /// Whether `port_id`'s last handle has closed (`STATUS_PORT_CLOSED`).
    pub fn is_closed(&self, port_id: PortId) -> bool {
        self.port(port_id).is_none_or(|p| p.closed)
    }

    /// Whether `port_id`'s receive-ready event must stay signaled (queued
    /// messages exist, the port is closed, or an async connect was refused).
    /// A port merely marked `disconnected` via `NtAlpcDisconnectPort` waits
    /// like an ordinary plain port and does NOT stay signaled.
    pub fn should_stay_ready(&self, port_id: PortId) -> bool {
        let Some(p) = self.port(port_id) else {
            return true;
        };
        !p.inbox.is_empty()
            || p.closed
            || matches!(
                p.role,
                PortRole::ClientComm {
                    state: ClientState::Refused,
                    ..
                }
            )
    }

    /// Whether `caller_port` belongs to the same server port group as
    /// `receiving_port` (the same port, or the listening `Connection` port and
    /// one of its accepted `ServerComm` ports).
    pub fn same_server_group(&self, caller_port: PortId, receiving_port: PortId) -> bool {
        if caller_port == receiving_port {
            return true;
        }
        let Some(caller) = self.port(caller_port) else {
            return false;
        };
        let Some(recv) = self.port(receiving_port) else {
            return false;
        };
        match (caller.role, recv.role) {
            (PortRole::ServerComm { conn, .. }, PortRole::Connection) => conn == receiving_port,
            (PortRole::Connection, PortRole::ServerComm { conn, .. }) => conn == caller_port,
            (PortRole::ServerComm { conn: a, .. }, PortRole::ServerComm { conn: b, .. }) => a == b,
            _ => false,
        }
    }

    /// Whether `caller_port` is authorized to map or transfer a section owned
    /// by `owner_port` (same port, or connected peer / server-group port).
    pub fn can_use_section(&self, caller_port: PortId, owner_port: PortId) -> bool {
        if self.same_server_group(caller_port, owner_port) {
            return true;
        }
        let Some(caller) = self.port(caller_port) else {
            return false;
        };
        let Some(owner) = self.port(owner_port) else {
            return false;
        };
        match (caller.role, owner.role) {
            (
                PortRole::ClientComm { conn, state },
                PortRole::ServerComm {
                    conn: oconn, peer, ..
                },
            ) => {
                conn == oconn
                    && (peer == caller_port || state == ClientState::Connected(owner_port))
            }
            (
                PortRole::ServerComm { conn, peer, .. },
                PortRole::ClientComm { conn: oconn, state },
            ) => {
                conn == oconn
                    && (peer == owner_port || state == ClientState::Connected(caller_port))
            }
            (PortRole::ClientComm { conn, .. }, PortRole::Connection) => conn == owner_port,
            (PortRole::Connection, PortRole::ClientComm { conn, .. }) => conn == caller_port,
            _ => false,
        }
    }

    /// Associate an I/O completion port with `port_id`
    /// (`AlpcAssociateCompletionPortInformation`). A port has one for
    /// life: a port that has one refuses another with
    /// [`AlpcError::AlreadySet`]. `iocp` is only consumed on `Ok`, so the
    /// caller drops a refused one outside the engine lock.
    pub fn associate_iocp(
        &mut self,
        port_id: PortId,
        iocp: &mut Option<I>,
    ) -> Result<(), AlpcError> {
        let p = self.port_mut(port_id).ok_or(AlpcError::InvalidPort)?;
        let has_one = p.iocp.is_some();
        if has_one {
            return Err(AlpcError::AlreadySet);
        }
        p.iocp = iocp.take();
        Ok(())
    }

    /// Borrow the IOCP target currently associated with `port_id`.
    pub fn port_iocp(&self, port_id: PortId) -> Option<&I> {
        self.port(port_id)?.iocp.as_ref()
    }

    /// Associate a kernel callback object + context with `port_id`
    /// (`AlpcRegisterCallbackInformation`, kernel-mode only), returning any
    /// previous association so the caller can drop it outside the engine lock.
    /// `callback` is only consumed on `Ok`.
    pub fn associate_callback(
        &mut self,
        port_id: PortId,
        callback: &mut Option<C>,
    ) -> Result<Option<C>, AlpcError> {
        let p = self.port_mut(port_id).ok_or(AlpcError::InvalidPort)?;
        Ok(core::mem::replace(&mut p.callback, callback.take()))
    }

    /// Borrow the callback target currently associated with `port_id`.
    pub fn port_callback(&self, port_id: PortId) -> Option<&C> {
        self.port(port_id)?.callback.as_ref()
    }

    /// Query basic port info: `(flags, sequence_no, port_context, max_message_len)`.
    ///
    /// Matches Windows 10 19045.2006: `Connection` ports always report
    /// `ALPC_PORFLG_ALLOW_LPC_REQUESTS` (`0x20000`) set in `Flags`.
    pub fn basic_info(&self, port_id: PortId) -> Result<(u32, u32, usize, usize), AlpcError> {
        let p = self.port(port_id).ok_or(AlpcError::InvalidPort)?;
        let (flags, ctx) = match p.role {
            PortRole::Connection => (p.flags | ALPC_PORFLG_ALLOW_LPC_REQUESTS, 0),
            PortRole::ServerComm { port_context, .. } => (p.flags, port_context),
            PortRole::ClientComm { .. } => (p.flags, 0),
        };
        Ok((flags, p.sequence_no, ctx, p.max_message_len))
    }

    /// Borrow the front queued message in `port_id`'s inbox without popping it.
    pub fn peek_inbox_front(&self, port_id: PortId) -> Option<&Message<S, H>> {
        self.port(port_id)?.inbox.front()
    }

    /// Whether `port_id` currently has at least one queued message in its inbox.
    pub fn has_messages(&self, port_id: PortId) -> bool {
        self.inbox_len(port_id) > 0
    }

    /// Number of queued messages currently sitting in `port_id`'s inbox.
    pub fn inbox_len(&self, port_id: PortId) -> usize {
        self.port(port_id).map_or(0, |p| p.inbox.len())
    }

    /// How many messages have ever been queued to `port_id`, modulo 2^32.
    /// A message put back by [`Engine::requeue_front`] is not counted again.
    /// The kernel releases a waitable port's semaphore by the difference
    /// between two readings.
    pub fn arrivals(&self, port_id: PortId) -> u32 {
        self.port(port_id).map_or(0, |p| p.sequence_no)
    }

    /// Initiate a client connection to `conn_port` (`NtAlpcConnectPort(Ex)` /
    /// `NtConnectPort`). Creates the `ClientComm` port, enqueues an
    /// `LPC_CONNECTION_REQUEST` onto `conn_port`, and registers a pending
    /// connection slot.
    ///
    /// `waiter` and `sender` are only consumed on `Ok`, so callers holding a
    /// lock around `Engine` never drop kernel references on an error path.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_connect(
        &mut self,
        conn_port: PortId,
        client_pid: usize,
        client_tid: usize,
        payload: Vec<u8>,
        view: Option<ViewTransfer>,
        waiter: &mut Option<W>,
        flags: u32,
        max_message_len: usize,
        impersonation_level: u32,
        sender: &mut S,
    ) -> ConnectResult<W, I, C> {
        let (conn_max, conn_kind) = {
            let c = self.port(conn_port).ok_or(AlpcError::InvalidPort)?;
            if c.disconnected || !matches!(c.role, PortRole::Connection) {
                return Err(AlpcError::Disconnected);
            }
            if c.inbox.len() >= c.max_inbox_messages
                || c.queued_bytes.saturating_add(payload.len()) > c.max_inbox_bytes
            {
                return Err(AlpcError::QuotaExceeded);
            }
            (c.max_message_len, c.kind)
        };
        let eff_max = if max_message_len == 0 {
            conn_max
        } else {
            max_message_len.min(conn_max)
        };
        if payload.len() > eff_max {
            return Err(AlpcError::MessageTooLong);
        }

        self.ports.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
        self.pending
            .try_reserve(1)
            .map_err(|_| AlpcError::NoMemory)?;
        {
            let c = self.port_mut(conn_port).ok_or(AlpcError::InvalidPort)?;
            c.inbox.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
        }

        let client_id = self.alloc_port_id();
        let msg_id = self.alloc_msg_id();
        let cb_id = self.alloc_callback_id() as usize;
        let clamped_imp = impersonation_level.min(3);
        let taken_waiter = waiter.take();
        let taken_sender = core::mem::take(sender);

        self.ports.push(PortState {
            id: client_id,
            role: PortRole::ClientComm {
                conn: conn_port,
                state: ClientState::Connecting,
            },
            kind: conn_kind,
            flags,
            max_message_len: eff_max,
            max_inbox_messages: DEFAULT_MAX_INBOX_MESSAGES,
            max_inbox_bytes: DEFAULT_MAX_INBOX_BYTES.max(eff_max),
            queued_bytes: 0,
            impersonation_level: clamped_imp,
            sequence_no: 0,
            owner_create_time: 0,
            server_session_id: 0,
            server_pid: 0,
            disconnected: false,
            closed: false,
            inbox: VecDeque::new(),
            iocp: None,
            callback: None,
            accepted_connects: VecDeque::new(),
            meta: P::default(),
        });

        let is_sync = taken_waiter.is_some();
        self.pending.push(PendingSlot {
            id: msg_id,
            other_port: client_id,
            holder_port: conn_port,
            is_connect: true,
            is_sync,
            phase: SlotPhase::Queued,
            waiter: taken_waiter,
            message_context: 0,
            callback_id: cb_id,
            outcome: None,
        });

        let conn_req_type = match conn_kind {
            PortKind::Alpc => LPC_CONNECTION_REQUEST | LPC_CONTINUATION_REQUIRED,
            PortKind::Lpc => LPC_CONNECTION_REQUEST,
        };
        let c = self.port_mut(conn_port).ok_or(AlpcError::InvalidPort)?;
        let conn_iocp = c.iocp.clone();
        let conn_cb = c.callback.clone();
        c.sequence_no = c.sequence_no.wrapping_add(1);
        let seq = c.sequence_no;
        c.queued_bytes = c.queued_bytes.saturating_add(payload.len());
        c.inbox.push_back(Message {
            id: msg_id,
            msg_type: conn_req_type,
            data_info_offset: 0,
            client_pid,
            client_tid,
            callback_id: 0,
            port_context: 0,
            message_context: 0,
            sequence: seq,
            impersonation_level: clamped_imp,
            source_port: client_id,
            expects_reply: true,
            payload,
            view,
            handle: None,
            extra_handles: Vec::new(),
            sender: taken_sender,
        });

        Ok((
            client_id,
            msg_id,
            Wake {
                port: Some(conn_port),
                iocp: conn_iocp,
                callback: conn_cb,
                waiter: None,
            },
        ))
    }

    /// Accept or refuse a pending `LPC_CONNECTION_REQUEST`
    /// (`NtAlpcAcceptConnectPort`).
    #[allow(clippy::too_many_arguments)]
    pub fn accept_connect(
        &mut self,
        conn_port: PortId,
        msg_id: MessageId,
        accept: bool,
        port_context: usize,
        reply_payload: Vec<u8>,
        reply_view: Option<ViewTransfer>,
        flags: u32,
        max_message_len: usize,
    ) -> AcceptResult<W, I, C> {
        let slot_idx = self
            .pending
            .iter()
            .position(|s| {
                s.id == msg_id && s.is_connect && s.holder_port == conn_port && s.outcome.is_none()
            })
            .ok_or(AlpcError::ReplyMismatch)?;
        if self.pending[slot_idx].phase == SlotPhase::Canceled {
            return Err(AlpcError::RequestCanceled);
        }
        self.accept_connect_slot(
            slot_idx,
            accept,
            port_context,
            reply_payload,
            reply_view,
            flags,
            max_message_len,
        )
    }

    /// Accept or refuse a pending `LPC_CONNECTION_REQUEST` without knowing the
    /// listening connection port handle (legacy `NtAcceptConnectPort`).
    #[allow(clippy::too_many_arguments)]
    pub fn accept_connect_any(
        &mut self,
        msg_id: MessageId,
        accept: bool,
        port_context: usize,
        reply_payload: Vec<u8>,
        reply_view: Option<ViewTransfer>,
        flags: u32,
        max_message_len: usize,
    ) -> AcceptResult<W, I, C> {
        let slot_idx = self
            .pending
            .iter()
            .position(|s| s.id == msg_id && s.is_connect && s.outcome.is_none())
            .ok_or(AlpcError::ReplyMismatch)?;
        if self.pending[slot_idx].phase == SlotPhase::Canceled {
            return Err(AlpcError::RequestCanceled);
        }
        self.accept_connect_slot(
            slot_idx,
            accept,
            port_context,
            reply_payload,
            reply_view,
            flags,
            max_message_len,
        )
    }

    /// Return the connecting `ClientComm` port ID for a pending connection
    /// request `msg_id` owned by `conn_port` (used by legacy `NtAcceptConnectPort`
    /// to map the client's `PORT_VIEW` into the server process before waking
    /// the client).
    pub fn pending_connect_client(&self, conn_port: PortId, msg_id: MessageId) -> Option<PortId> {
        self.pending
            .iter()
            .find(|s| {
                s.id == msg_id
                    && s.is_connect
                    && s.holder_port == conn_port
                    && s.outcome.is_none()
                    && s.phase != SlotPhase::Canceled
            })
            .map(|s| s.other_port)
    }

    #[allow(clippy::too_many_arguments)]
    fn accept_connect_slot(
        &mut self,
        slot_idx: usize,
        accept: bool,
        port_context: usize,
        reply_payload: Vec<u8>,
        reply_view: Option<ViewTransfer>,
        flags: u32,
        max_message_len: usize,
    ) -> AcceptResult<W, I, C> {
        let conn_port = self.pending[slot_idx].holder_port;
        let msg_id = self.pending[slot_idx].id;
        let client_port = self.pending[slot_idx].other_port;
        let is_sync = self.pending[slot_idx].is_sync;
        let msg_ctx = self.pending[slot_idx].message_context;
        let cb_id = self.pending[slot_idx].callback_id;

        if !accept {
            if !is_sync {
                // Asynchronous connection refusal: Windows queues nothing and
                // marks `client_port` refused so both receive and send fail
                // with `STATUS_PORT_CONNECTION_REFUSED`, while waking any
                // blocked receiver or associated IOCP/callback.
                self.pending.swap_remove(slot_idx);
                let mut wake = Wake::none();
                if let Some(cp) = self.port_mut(client_port) {
                    cp.role = PortRole::ClientComm {
                        conn: conn_port,
                        state: ClientState::Refused,
                    };
                    cp.disconnected = true;
                    wake = Wake {
                        port: Some(client_port),
                        iocp: cp.iocp.clone(),
                        callback: cp.callback.clone(),
                        waiter: None,
                    };
                }
                return Ok((None, wake));
            }
            if let Some(cp) = self.port_mut(client_port) {
                cp.role = PortRole::ClientComm {
                    conn: conn_port,
                    state: ClientState::Refused,
                };
                cp.disconnected = true;
            }
            let w = self.pending[slot_idx].waiter.take();
            self.pending[slot_idx].phase = SlotPhase::Resolved;
            self.pending[slot_idx].outcome = Some(ReplyOutcome::Refused {
                payload: reply_payload,
            });
            return Ok((
                None,
                Wake {
                    port: None,
                    iocp: None,
                    callback: None,
                    waiter: w,
                },
            ));
        }

        let (conn_max, conn_kind) = self
            .port(conn_port)
            .map(|c| (c.max_message_len, c.kind))
            .unwrap_or((65536, PortKind::Alpc));
        let eff_max = if max_message_len == 0 {
            conn_max
        } else {
            max_message_len.min(conn_max)
        };
        let server_comm = self.alloc_port_id();
        self.ports.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
        if !is_sync
            && let Some(cp) = self.port_mut(client_port)
            && !cp.closed
        {
            cp.inbox.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
        }
        self.ports.push(PortState {
            id: server_comm,
            role: PortRole::ServerComm {
                conn: conn_port,
                peer: client_port,
                port_context,
            },
            kind: conn_kind,
            flags,
            max_message_len: eff_max,
            max_inbox_messages: DEFAULT_MAX_INBOX_MESSAGES,
            max_inbox_bytes: DEFAULT_MAX_INBOX_BYTES.max(eff_max),
            queued_bytes: 0,
            impersonation_level: SECURITY_IMPERSONATION,
            sequence_no: 0,
            owner_create_time: 0,
            server_session_id: 0,
            server_pid: 0,
            disconnected: false,
            closed: false,
            inbox: VecDeque::new(),
            iocp: None,
            callback: None,
            accepted_connects: VecDeque::new(),
            meta: P::default(),
        });

        if let Some(cp) = self.port_mut(client_port) {
            cp.role = PortRole::ClientComm {
                conn: conn_port,
                state: ClientState::Connected(server_comm),
            };
        }
        self.record_accepted_connect(conn_port, msg_id);

        if !is_sync {
            // Asynchronous connection acceptance: deliver `LPC_CONNECTION_REPLY`
            // into `client_port`'s inbox and wake its wait event / IOCP / callback.
            self.pending.swap_remove(slot_idx);
            let mut wake = Wake::none();
            if let Some(cp) = self.port_mut(client_port)
                && !cp.closed
            {
                cp.sequence_no = cp.sequence_no.wrapping_add(1);
                let seq = cp.sequence_no;
                cp.queued_bytes = cp.queued_bytes.saturating_add(reply_payload.len());
                cp.inbox.push_back(Message {
                    id: msg_id,
                    msg_type: LPC_CONNECTION_REPLY,
                    data_info_offset: 0,
                    client_pid: 0,
                    client_tid: 0,
                    callback_id: cb_id,
                    port_context: 0,
                    message_context: msg_ctx,
                    sequence: seq,
                    impersonation_level: SECURITY_IMPERSONATION,
                    source_port: server_comm,
                    expects_reply: false,
                    payload: reply_payload,
                    view: reply_view,
                    handle: None,
                    extra_handles: Vec::new(),
                    sender: S::default(),
                });
                wake = Wake {
                    port: Some(client_port),
                    iocp: cp.iocp.clone(),
                    callback: cp.callback.clone(),
                    waiter: None,
                };
            }
            return Ok((Some(server_comm), wake));
        }

        let w = self.pending[slot_idx].waiter.take();
        self.pending[slot_idx].phase = SlotPhase::Resolved;
        self.pending[slot_idx].outcome = Some(ReplyOutcome::Accepted {
            server_comm,
            payload: reply_payload,
            view: reply_view,
        });

        Ok((
            Some(server_comm),
            Wake {
                port: None,
                iocp: None,
                callback: None,
                waiter: w,
            },
        ))
    }

    /// Pop the next queued message from `port_id`'s inbox (if any).
    ///
    /// Transitions any matching queued `PendingSlot` into [`SlotPhase::Held`]
    /// so `port_id` (or its server group) now owns `msg.id`.
    pub fn try_receive(&mut self, port_id: PortId) -> Result<Option<Message<S, H>>, AlpcError> {
        let popped = {
            let p = self.port_mut(port_id).ok_or(AlpcError::InvalidPort)?;
            if let Some(msg) = p.inbox.pop_front() {
                p.queued_bytes = p.queued_bytes.saturating_sub(msg.payload.len());
                Some(msg)
            } else {
                if matches!(
                    p.role,
                    PortRole::ClientComm {
                        state: ClientState::Refused,
                        ..
                    }
                ) {
                    return Err(AlpcError::ConnectionRefused);
                }
                if p.closed {
                    return Err(AlpcError::PortClosed);
                }
                None
            }
        };
        if let Some(ref msg) = popped
            && msg.expects_reply
            && let Some(slot) = self
                .pending
                .iter_mut()
                .find(|s| s.id == msg.id && s.phase == SlotPhase::Queued)
        {
            slot.phase = SlotPhase::Held;
        }
        Ok(popped)
    }

    /// Validate that `sender_port` currently owns a live non-connect message
    /// `msg_id` and return its index in `self.pending`.
    fn lookup_owned_slot(
        &mut self,
        sender_port: PortId,
        msg_id: MessageId,
        consume_if_canceled: bool,
    ) -> Result<usize, AlpcError> {
        if self.port(sender_port).is_none() {
            return Err(AlpcError::InvalidPort);
        }
        if self.is_accepted_connect(msg_id) {
            return Err(AlpcError::AccessDenied);
        }
        let Some(idx) = self.pending.iter().position(|s| s.id == msg_id) else {
            return Err(AlpcError::InvalidMessage);
        };
        if self.pending[idx].is_connect {
            return Err(AlpcError::InvalidMessage);
        }
        let holder = self.pending[idx].holder_port;
        if !self.same_server_group(sender_port, holder) {
            return Err(AlpcError::AccessDenied);
        }
        match self.pending[idx].phase {
            SlotPhase::Held => Ok(idx),
            SlotPhase::Canceled => {
                if consume_if_canceled {
                    self.pending.swap_remove(idx);
                }
                Err(AlpcError::RequestCanceled)
            }
            SlotPhase::Queued | SlotPhase::Resolved => Err(AlpcError::InvalidMessage),
        }
    }

    /// Send a final reply (`ALPC_MSGFLG_RELEASE_MESSAGE` / `LPC_REPLY`) for a
    /// message currently held by `sender_port` (or its server group), consuming
    /// ownership.
    ///
    /// Carries `msg_type_flags & 0x4F00` onto `LPC_REPLY` (`0x0002`), preserves
    /// the request's kernel-assigned `CallbackId`, and routes replies to a
    /// `ServerComm` requester onto its listening `Connection` port.
    /// `handle` and `sender` are only consumed on `Ok`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_reply(
        &mut self,
        sender_port: PortId,
        msg_id: MessageId,
        msg_type_flags: u16,
        client_pid: usize,
        client_tid: usize,
        payload: Vec<u8>,
        view: Option<ViewTransfer>,
        handle: &mut Option<H>,
        max_impersonation: u32,
        sender: &mut S,
    ) -> Result<Wake<W, I, C>, AlpcError> {
        let eff_imp = {
            let port = self.port(sender_port).ok_or(AlpcError::InvalidPort)?;
            port.impersonation_level.min(max_impersonation.min(3))
        };
        let slot_idx = self.lookup_owned_slot(sender_port, msg_id, true)?;
        let reply_type = reply_message_type(msg_type_flags);

        if !self.pending[slot_idx].is_sync {
            let other_port = self.pending[slot_idx].other_port;
            let Some((deliver_port, deliver_port_ctx)) = self.resolve_delivery_target(other_port)
            else {
                self.pending.swap_remove(slot_idx);
                return Err(AlpcError::RequestCanceled);
            };
            {
                let Some(d) = self.port_mut(deliver_port) else {
                    self.pending.swap_remove(slot_idx);
                    return Err(AlpcError::RequestCanceled);
                };
                if d.closed {
                    self.pending.swap_remove(slot_idx);
                    return Err(AlpcError::RequestCanceled);
                }
                d.inbox.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
            }
            let slot = self.pending.swap_remove(slot_idx);
            let taken_handle = handle.take();
            let taken_sender = core::mem::take(sender);
            let d = self
                .port_mut(deliver_port)
                .ok_or(AlpcError::RequestCanceled)?;
            let dest_iocp = d.iocp.clone();
            let dest_cb = d.callback.clone();
            d.sequence_no = d.sequence_no.wrapping_add(1);
            let seq = d.sequence_no;
            d.queued_bytes = d.queued_bytes.saturating_add(payload.len());
            d.inbox.push_back(Message {
                id: msg_id,
                msg_type: reply_type,
                data_info_offset: 0,
                client_pid,
                client_tid,
                callback_id: slot.callback_id,
                port_context: deliver_port_ctx,
                message_context: slot.message_context,
                sequence: seq,
                impersonation_level: eff_imp,
                source_port: sender_port,
                expects_reply: false,
                payload,
                view,
                handle: taken_handle,
                extra_handles: Vec::new(),
                sender: taken_sender,
            });
            return Ok(Wake {
                port: Some(deliver_port),
                iocp: dest_iocp,
                callback: dest_cb,
                waiter: None,
            });
        }

        let taken_handle = handle.take();
        let taken_sender = core::mem::take(sender);
        let cb_id = self.pending[slot_idx].callback_id;
        let w = self.pending[slot_idx].waiter.take();
        self.pending[slot_idx].phase = SlotPhase::Resolved;
        self.pending[slot_idx].outcome = Some(ReplyOutcome::Replied(Message {
            id: msg_id,
            msg_type: reply_type,
            data_info_offset: 0,
            client_pid,
            client_tid,
            callback_id: cb_id,
            port_context: 0,
            message_context: 0,
            sequence: 0,
            impersonation_level: eff_imp,
            source_port: sender_port,
            expects_reply: false,
            payload,
            view,
            handle: taken_handle,
            extra_handles: Vec::new(),
            sender: taken_sender,
        }));

        Ok(Wake {
            port: None,
            iocp: None,
            callback: None,
            waiter: w,
        })
    }

    /// Continue an existing held message (`MessageId != 0` without
    /// `ALPC_MSGFLG_RELEASE_MESSAGE`), transferring ownership to the other
    /// side as a continuation request (`0x2001` on ALPC, `0x0001` on LPC).
    ///
    /// After transferring ownership, the original side's later release fails
    /// with [`AlpcError::AccessDenied`].
    #[allow(clippy::too_many_arguments)]
    pub fn continue_message(
        &mut self,
        sender_port: PortId,
        msg_id: MessageId,
        msg_type: u16,
        data_info_offset: u16,
        client_pid: usize,
        client_tid: usize,
        payload: Vec<u8>,
        view: Option<ViewTransfer>,
        handle: &mut Option<H>,
        waiter: &mut Option<W>,
        max_impersonation: u32,
        sender: &mut S,
    ) -> Result<Wake<W, I, C>, AlpcError> {
        let eff_imp = {
            let port = self.port(sender_port).ok_or(AlpcError::InvalidPort)?;
            port.impersonation_level.min(max_impersonation.min(3))
        };
        let slot_idx = self.lookup_owned_slot(sender_port, msg_id, false)?;

        if self.pending[slot_idx].is_sync {
            let taken_handle = handle.take();
            let taken_sender = core::mem::take(sender);
            let cb_id = self.pending[slot_idx].callback_id;
            let other_port = self.pending[slot_idx].other_port;
            let w = self.pending[slot_idx].waiter.take();
            self.pending[slot_idx].holder_port = other_port;
            self.pending[slot_idx].other_port = sender_port;
            self.pending[slot_idx].is_sync = false;
            self.pending[slot_idx].phase = SlotPhase::Resolved;
            self.pending[slot_idx].outcome = Some(ReplyOutcome::Replied(Message {
                id: msg_id,
                msg_type,
                data_info_offset,
                client_pid,
                client_tid,
                callback_id: cb_id,
                port_context: 0,
                message_context: 0,
                sequence: 0,
                impersonation_level: eff_imp,
                source_port: sender_port,
                expects_reply: true,
                payload,
                view,
                handle: taken_handle,
                extra_handles: Vec::new(),
                sender: taken_sender,
            }));
            return Ok(Wake {
                port: None,
                iocp: None,
                callback: None,
                waiter: w,
            });
        }

        let other_port = self.pending[slot_idx].other_port;
        let Some((deliver_port, deliver_port_ctx)) = self.resolve_delivery_target(other_port)
        else {
            return Err(AlpcError::RequestCanceled);
        };
        {
            let d = self
                .port_mut(deliver_port)
                .ok_or(AlpcError::RequestCanceled)?;
            if d.closed {
                return Err(AlpcError::RequestCanceled);
            }
            d.inbox.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
        }
        let taken_handle = handle.take();
        let taken_sender = core::mem::take(sender);
        let taken_waiter = waiter.take();
        let cb_id = self.pending[slot_idx].callback_id;
        let msg_ctx = self.pending[slot_idx].message_context;
        self.pending[slot_idx].holder_port = deliver_port;
        self.pending[slot_idx].other_port = sender_port;
        self.pending[slot_idx].phase = SlotPhase::Queued;
        if let Some(w) = taken_waiter {
            self.pending[slot_idx].waiter = Some(w);
            self.pending[slot_idx].is_sync = true;
        }

        let d = self
            .port_mut(deliver_port)
            .ok_or(AlpcError::RequestCanceled)?;
        let dest_iocp = d.iocp.clone();
        let dest_cb = d.callback.clone();
        d.sequence_no = d.sequence_no.wrapping_add(1);
        let seq = d.sequence_no;
        d.queued_bytes = d.queued_bytes.saturating_add(payload.len());
        d.inbox.push_back(Message {
            id: msg_id,
            msg_type,
            data_info_offset,
            client_pid,
            client_tid,
            callback_id: cb_id,
            port_context: deliver_port_ctx,
            message_context: msg_ctx,
            sequence: seq,
            impersonation_level: eff_imp,
            source_port: sender_port,
            expects_reply: true,
            payload,
            view,
            handle: taken_handle,
            extra_handles: Vec::new(),
            sender: taken_sender,
        });
        Ok(Wake {
            port: Some(deliver_port),
            iocp: dest_iocp,
            callback: dest_cb,
            waiter: None,
        })
    }

    /// Check whether `msg_id` currently matches an unanswered non-connect
    /// pending request answerable by `sender_port`.
    pub fn is_pending_reply(&self, sender_port: PortId, msg_id: MessageId) -> bool {
        if self.port(sender_port).is_none() {
            return false;
        }
        self.pending.iter().any(|s| {
            s.id == msg_id
                && !s.is_connect
                && matches!(s.phase, SlotPhase::Queued | SlotPhase::Held)
                && self.same_server_group(sender_port, s.holder_port)
        })
    }

    /// Update the `message_context` recorded on a pending request/connect slot.
    pub fn set_pending_message_context(&mut self, msg_id: MessageId, message_context: usize) {
        if let Some(slot) = self.pending.iter_mut().find(|s| s.id == msg_id) {
            slot.message_context = message_context;
        }
    }

    /// Send a new request or datagram (`MessageId == 0`) from `sender_port`:
    /// - `ClientComm` sends to its `Connection` port.
    /// - `ServerComm` sends to its `ClientComm` peer, requiring
    ///   `ALPC_PORFLG_ALLOW_LPC_REQUESTS` on an ALPC client port.
    /// - `Connection` sends to itself.
    ///
    /// When `expects_reply` is true, registers a pending slot with a
    /// kernel-assigned monotonic `CallbackId` and returns [`SendInfo`].
    /// `handle`, `waiter`, and `sender` are only consumed on `Ok`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_message(
        &mut self,
        sender_port: PortId,
        msg_type: u16,
        data_info_offset: u16,
        client_pid: usize,
        client_tid: usize,
        message_context: usize,
        payload: Vec<u8>,
        view: Option<ViewTransfer>,
        handle: &mut Option<H>,
        expects_reply: bool,
        waiter: &mut Option<W>,
        max_impersonation: u32,
        sender: &mut S,
    ) -> Result<(SendInfo, Wake<W, I, C>), AlpcError> {
        let (dest_port, port_context, sender_port_ctx, max_len, sender_imp, sender_kind) = {
            let p = self.port(sender_port).ok_or(AlpcError::InvalidPort)?;
            match p.role {
                PortRole::ClientComm {
                    state: ClientState::Connecting,
                    ..
                } => return Err(AlpcError::LpcRequestsNotAllowed),
                PortRole::ClientComm {
                    state: ClientState::Refused,
                    ..
                } => return Err(AlpcError::ConnectionRefused),
                _ => {}
            }
            if p.disconnected || p.closed {
                return Err(AlpcError::Disconnected);
            }
            match p.role {
                PortRole::ClientComm {
                    conn,
                    state: ClientState::Connected(sp),
                } => {
                    let ctx = self
                        .port(sp)
                        .and_then(|sp| match sp.role {
                            PortRole::ServerComm { port_context, .. } => Some(port_context),
                            _ => None,
                        })
                        .unwrap_or(0);
                    (
                        conn,
                        ctx,
                        0,
                        p.max_message_len,
                        p.impersonation_level,
                        p.kind,
                    )
                }
                PortRole::ClientComm { .. } => unreachable!(),
                PortRole::ServerComm {
                    peer, port_context, ..
                } => {
                    let peer_p = self.port(peer).ok_or(AlpcError::Disconnected)?;
                    if peer_p.kind == PortKind::Alpc
                        && (peer_p.flags & ALPC_PORFLG_ALLOW_LPC_REQUESTS) == 0
                    {
                        return Err(AlpcError::LpcRequestsNotAllowed);
                    }
                    (
                        peer,
                        0,
                        port_context,
                        p.max_message_len,
                        p.impersonation_level,
                        p.kind,
                    )
                }
                PortRole::Connection => (
                    sender_port,
                    0,
                    0,
                    p.max_message_len,
                    p.impersonation_level,
                    p.kind,
                ),
            }
        };

        if payload.len() > max_len {
            return Err(AlpcError::MessageTooLong);
        }

        {
            let d = self.port(dest_port).ok_or(AlpcError::Disconnected)?;
            if d.disconnected || d.closed {
                return Err(AlpcError::Disconnected);
            }
            if d.inbox.len() >= d.max_inbox_messages
                || d.queued_bytes.saturating_add(payload.len()) > d.max_inbox_bytes
            {
                return Err(AlpcError::QuotaExceeded);
            }
        }

        if expects_reply {
            self.pending
                .try_reserve(1)
                .map_err(|_| AlpcError::NoMemory)?;
        }
        {
            let d = self.port_mut(dest_port).ok_or(AlpcError::InvalidPort)?;
            d.inbox.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
        }

        let msg_id = self.alloc_msg_id();
        let cb_id = if expects_reply {
            self.alloc_callback_id()
        } else {
            0
        };
        let eff_type = if (msg_type & 0xFF) != 0 {
            msg_type
        } else if expects_reply {
            let cont = match sender_kind {
                PortKind::Alpc => LPC_CONTINUATION_REQUIRED,
                PortKind::Lpc => 0,
            };
            LPC_REQUEST | cont | (msg_type & 0xFF00)
        } else {
            LPC_DATAGRAM | (msg_type & 0xFF00)
        };
        let eff_imp = sender_imp.min(max_impersonation.min(3));
        let taken_handle = handle.take();
        let taken_sender = core::mem::take(sender);

        if expects_reply {
            let taken_waiter = waiter.take();
            let is_sync = taken_waiter.is_some();
            self.pending.push(PendingSlot {
                id: msg_id,
                other_port: sender_port,
                holder_port: dest_port,
                is_connect: false,
                is_sync,
                phase: SlotPhase::Queued,
                waiter: taken_waiter,
                message_context,
                callback_id: cb_id as usize,
                outcome: None,
            });
        }

        let d = self.port_mut(dest_port).ok_or(AlpcError::InvalidPort)?;
        let dest_iocp = d.iocp.clone();
        let dest_cb = d.callback.clone();
        d.sequence_no = d.sequence_no.wrapping_add(1);
        let seq = d.sequence_no;
        d.queued_bytes = d.queued_bytes.saturating_add(payload.len());
        d.inbox.push_back(Message {
            id: msg_id,
            msg_type: eff_type,
            data_info_offset,
            client_pid,
            client_tid,
            callback_id: cb_id as usize,
            port_context,
            message_context,
            sequence: seq,
            impersonation_level: eff_imp,
            source_port: sender_port,
            expects_reply,
            payload,
            view,
            handle: taken_handle,
            extra_handles: Vec::new(),
            sender: taken_sender,
        });

        Ok((
            SendInfo {
                msg_id,
                callback_id: cb_id,
                sequence: seq,
                port_context: sender_port_ctx,
            },
            Wake {
                port: Some(dest_port),
                iocp: dest_iocp,
                callback: dest_cb,
                waiter: None,
            },
        ))
    }

    /// Take the resolved outcome of a pending wait (`msg_id`).
    ///
    /// Removes the slot for terminal outcomes (`LPC_REPLY`, `Accepted`,
    /// `Refused`, `Disconnected`, `Canceled`), or transitions the slot back to
    /// [`SlotPhase::Held`] when the waiter received a continuation
    /// (`expects_reply == true`) so the waiter now owns `msg_id`.
    pub fn take_reply(&mut self, msg_id: MessageId) -> Option<ReplyOutcome<S, H>> {
        let idx = self.pending.iter().position(|s| s.id == msg_id)?;
        let outcome_ref = self.pending[idx].outcome.as_ref()?;
        let is_continuation = matches!(
            outcome_ref,
            ReplyOutcome::Replied(m) if m.expects_reply
        );
        if is_continuation {
            let outcome = self.pending[idx].outcome.take();
            self.pending[idx].phase = SlotPhase::Held;
            return outcome;
        }
        let slot = self.pending.swap_remove(idx);
        slot.outcome
    }

    /// Attach additional indirect handles (`ALPC_HANDLEFLG_DUPLICATE_INDIRECT`)
    /// to an already-enqueued inbox message or resolved pending reply.
    /// `extra` is only consumed if the target message is found.
    pub fn set_message_extra_handles(
        &mut self,
        dest_port: Option<PortId>,
        msg_id: MessageId,
        extra: &mut Vec<H>,
    ) {
        if extra.is_empty() {
            return;
        }
        if let Some(dp) = dest_port
            && let Some(p) = self.port_mut(dp)
            && let Some(m) = p.inbox.iter_mut().rev().find(|m| m.id == msg_id)
        {
            m.extra_handles = core::mem::take(extra);
            return;
        }
        if let Some(slot) = self.pending.iter_mut().find(|s| s.id == msg_id)
            && let Some(ReplyOutcome::Replied(ref mut m)) = slot.outcome
        {
            m.extra_handles = core::mem::take(extra);
        }
    }

    /// Handle a synchronous requester timing out or being alerted/interrupted:
    /// - If the request is still queued (unreceived), converts it in place to
    ///   `LPC_CANCELED` (`0x000c`, 0 bytes, preserving `id`/`callback_id`/
    ///   `ClientId`) and removes the slot.
    /// - If the receiver already dequeued the request (`SlotPhase::Held`),
    ///   transitions the slot to [`SlotPhase::Canceled`] so the receiver's
    ///   first release returns `STATUS_REQUEST_CANCELED` and consumes it.
    pub fn abandon_pending(&mut self, msg_id: MessageId) -> AbandonedPending<S, W, H> {
        let Some(idx) = self.pending.iter().position(|s| s.id == msg_id) else {
            return AbandonedPending {
                outcome: None,
                waiter: None,
                dropped_handles: Vec::new(),
                dropped_senders: Vec::new(),
            };
        };
        if self.pending[idx].outcome.is_some() {
            let slot = self.pending.swap_remove(idx);
            return AbandonedPending {
                outcome: slot.outcome,
                waiter: slot.waiter,
                dropped_handles: Vec::new(),
                dropped_senders: Vec::new(),
            };
        }
        let mut dropped_handles = Vec::new();
        let mut dropped_senders = Vec::new();
        if self.pending[idx].is_connect {
            let slot = self.pending.swap_remove(idx);
            if slot.phase == SlotPhase::Queued
                && let Some(p) = self.port_mut(slot.holder_port)
                && let Some(pos) = p.inbox.iter().position(|m| m.id == msg_id)
                && let Some(removed) = p.inbox.remove(pos)
            {
                p.queued_bytes = p.queued_bytes.saturating_sub(removed.payload.len());
                if let Some(h) = removed.handle
                    && dropped_handles.try_reserve(1).is_ok()
                {
                    dropped_handles.push(h);
                }
                if dropped_handles
                    .try_reserve(removed.extra_handles.len())
                    .is_ok()
                {
                    dropped_handles.extend(removed.extra_handles);
                }
                if dropped_senders.try_reserve(1).is_ok() {
                    dropped_senders.push(removed.sender);
                }
            }
            return AbandonedPending {
                outcome: None,
                waiter: slot.waiter,
                dropped_handles,
                dropped_senders,
            };
        }
        match self.pending[idx].phase {
            SlotPhase::Queued => {
                let slot = self.pending.swap_remove(idx);
                self.convert_inbox_to_canceled(
                    slot.holder_port,
                    msg_id,
                    &mut dropped_handles,
                    &mut dropped_senders,
                );
                AbandonedPending {
                    outcome: None,
                    waiter: slot.waiter,
                    dropped_handles,
                    dropped_senders,
                }
            }
            SlotPhase::Held => {
                let w = self.pending[idx].waiter.take();
                self.pending[idx].is_sync = false;
                self.pending[idx].phase = SlotPhase::Canceled;
                self.enforce_canceled_slot_cap();
                AbandonedPending {
                    outcome: None,
                    waiter: w,
                    dropped_handles,
                    dropped_senders,
                }
            }
            SlotPhase::Canceled | SlotPhase::Resolved => {
                let w = self.pending[idx].waiter.take();
                AbandonedPending {
                    outcome: None,
                    waiter: w,
                    dropped_handles,
                    dropped_senders,
                }
            }
        }
    }

    /// Cancel an in-flight message (`NtAlpcCancelMessage`), matching Windows
    /// 10 19045.2006 semantics:
    /// - `msg_id == 0` -> [`AlpcError::MessageNotFound`]
    /// - unknown / non-tracked id -> [`AlpcError::InvalidMessage`]
    /// - unrelated port / accepted connect -> [`AlpcError::AccessDenied`]
    /// - already canceled -> [`AlpcError::RequestCanceled`]
    /// - queued request -> converts inbox message to `LPC_CANCELED`, wakes
    ///   sync waiter if any, returns [`CancelOutcome::Canceled`] (`STATUS_SUCCESS`)
    /// - held request canceled by sender -> returns [`CancelOutcome::Retrieved`]
    ///   (`STATUS_MESSAGE_RETRIEVED`) without modifying the slot
    /// - held request canceled by receiver -> transitions to `Canceled`, queues
    ///   `LPC_CANCELED` to async requester (or wakes sync waiter), returns
    ///   [`CancelOutcome::Pending`] (`STATUS_PENDING`).
    #[allow(clippy::type_complexity)]
    pub fn cancel_message(
        &mut self,
        caller_port: PortId,
        msg_id: MessageId,
    ) -> Result<(CancelOutcome, Wake<W, I, C>, Vec<H>, Vec<S>), AlpcError> {
        if self.port(caller_port).is_none() {
            return Err(AlpcError::InvalidPort);
        }
        if msg_id.0 == 0 {
            return Err(AlpcError::MessageNotFound);
        }
        if self.is_accepted_connect(msg_id) {
            return Err(AlpcError::AccessDenied);
        }
        let Some(s_idx) = self.pending.iter().position(|s| s.id == msg_id) else {
            return Err(AlpcError::InvalidMessage);
        };
        let other_port = self.pending[s_idx].other_port;
        let holder_port = self.pending[s_idx].holder_port;
        let is_sender =
            caller_port == other_port || self.same_server_group(caller_port, other_port);
        let is_receiver =
            caller_port == holder_port || self.same_server_group(caller_port, holder_port);
        if !is_sender && !is_receiver {
            return Err(AlpcError::AccessDenied);
        }

        let mut dropped_handles = Vec::new();
        let mut dropped_senders = Vec::new();
        match self.pending[s_idx].phase {
            SlotPhase::Canceled => Err(AlpcError::RequestCanceled),
            SlotPhase::Resolved => Err(AlpcError::InvalidMessage),
            SlotPhase::Queued => {
                self.convert_inbox_to_canceled(
                    holder_port,
                    msg_id,
                    &mut dropped_handles,
                    &mut dropped_senders,
                );
                if self.pending[s_idx].is_sync {
                    self.pending[s_idx].phase = SlotPhase::Resolved;
                    self.pending[s_idx].outcome = Some(ReplyOutcome::Canceled);
                    let w = self.pending[s_idx].waiter.take();
                    return Ok((
                        CancelOutcome::Canceled,
                        Wake {
                            port: None,
                            iocp: None,
                            callback: None,
                            waiter: w,
                        },
                        dropped_handles,
                        dropped_senders,
                    ));
                }
                self.pending[s_idx].phase = SlotPhase::Canceled;
                self.enforce_canceled_slot_cap();
                Ok((
                    CancelOutcome::Canceled,
                    Wake::none(),
                    dropped_handles,
                    dropped_senders,
                ))
            }
            SlotPhase::Held => {
                if !is_receiver {
                    // Sender tried to cancel a message already retrieved by receiver.
                    return Ok((
                        CancelOutcome::Retrieved,
                        Wake::none(),
                        dropped_handles,
                        dropped_senders,
                    ));
                }
                if self.pending[s_idx].is_sync {
                    self.pending[s_idx].phase = SlotPhase::Resolved;
                    self.pending[s_idx].outcome = Some(ReplyOutcome::Canceled);
                    let w = self.pending[s_idx].waiter.take();
                    return Ok((
                        CancelOutcome::Pending,
                        Wake {
                            port: None,
                            iocp: None,
                            callback: None,
                            waiter: w,
                        },
                        dropped_handles,
                        dropped_senders,
                    ));
                }
                // Receiver cancels a held async request: mark Canceled and
                // deliver `LPC_CANCELED` (preserving `MessageId`/`CallbackId`)
                // to the requester.
                let cb_id = self.pending[s_idx].callback_id;
                let msg_ctx = self.pending[s_idx].message_context;
                self.pending[s_idx].phase = SlotPhase::Canceled;
                self.enforce_canceled_slot_cap();
                let mut wake = Wake::none();
                if let Some((deliver_port, deliver_port_ctx)) =
                    self.resolve_delivery_target(other_port)
                    && let Some(d) = self.port_mut(deliver_port)
                    && !d.closed
                    && d.inbox.try_reserve(1).is_ok()
                {
                    d.sequence_no = d.sequence_no.wrapping_add(1);
                    let seq = d.sequence_no;
                    let iocp = d.iocp.clone();
                    let cb = d.callback.clone();
                    d.inbox.push_back(Message {
                        id: msg_id,
                        msg_type: LPC_CANCELED,
                        data_info_offset: 0,
                        client_pid: 0,
                        client_tid: 0,
                        callback_id: cb_id,
                        port_context: deliver_port_ctx,
                        message_context: msg_ctx,
                        sequence: seq,
                        impersonation_level: 0,
                        source_port: caller_port,
                        expects_reply: false,
                        payload: Vec::new(),
                        view: None,
                        handle: None,
                        extra_handles: Vec::new(),
                        sender: S::default(),
                    });
                    wake = Wake {
                        port: Some(deliver_port),
                        iocp,
                        callback: cb,
                        waiter: None,
                    };
                }
                Ok((
                    CancelOutcome::Pending,
                    wake,
                    dropped_handles,
                    dropped_senders,
                ))
            }
        }
    }

    /// Queue a notice about thread `tid` of process `pid` onto the server of
    /// `registered_port`: `LPC_CLIENT_DIED` with the exiting thread's
    /// creation time, for a terminate port (`NtRegisterThreadTerminatePort`)
    /// or a process's exception port, or `LPC_UNREGISTER_PROCESS` with the
    /// process's id. Nobody answers a notice.
    pub fn notify(
        &mut self,
        registered_port: PortId,
        msg_type: u16,
        pid: usize,
        tid: usize,
        value: u64,
    ) -> Option<Wake<W, I, C>> {
        let (dest_port, port_context) = {
            let p = self.port(registered_port)?;
            match p.role {
                PortRole::ClientComm {
                    conn,
                    state: ClientState::Connected(sp),
                } => {
                    let ctx = self
                        .port(sp)
                        .and_then(|s| match s.role {
                            PortRole::ServerComm { port_context, .. } => Some(port_context),
                            _ => None,
                        })
                        .unwrap_or(0);
                    (conn, ctx)
                }
                PortRole::ClientComm { .. } => return None,
                PortRole::ServerComm {
                    conn, port_context, ..
                } => (conn, port_context),
                PortRole::Connection => (registered_port, 0),
            }
        };
        let msg_id = self.alloc_msg_id();
        let d = self.port_mut(dest_port)?;
        if d.closed || d.inbox.try_reserve(1).is_err() {
            return None;
        }
        let mut payload = Vec::new();
        if payload.try_reserve_exact(8).is_err() {
            return None;
        }
        payload.extend_from_slice(&value.to_le_bytes());
        d.sequence_no = d.sequence_no.wrapping_add(1);
        let seq = d.sequence_no;
        d.queued_bytes = d.queued_bytes.saturating_add(payload.len());
        let iocp = d.iocp.clone();
        let cb = d.callback.clone();
        d.inbox.push_back(Message {
            id: msg_id,
            msg_type,
            data_info_offset: 0,
            client_pid: pid,
            client_tid: tid,
            callback_id: 0,
            port_context,
            message_context: 0,
            sequence: seq,
            impersonation_level: 0,
            source_port: registered_port,
            expects_reply: false,
            payload,
            view: None,
            handle: None,
            extra_handles: Vec::new(),
            sender: S::default(),
        });
        Some(Wake {
            port: Some(dest_port),
            iocp,
            callback: cb,
            waiter: None,
        })
    }

    /// Mark `port_id` disconnected (`NtAlpcDisconnectPort`).
    ///
    /// On Windows 10, `NtAlpcDisconnectPort` only marks the port so future
    /// sends (and connects, for a connection port) fail with
    /// `STATUS_PORT_DISCONNECTED`; a second call also returns
    /// `STATUS_PORT_DISCONNECTED`. Pending requests/connections keep waiting,
    /// and `LPC_PORT_CLOSED` is deferred until the last handle closes
    /// ([`Self::close_port`]).
    pub fn disconnect_port(&mut self, port_id: PortId) -> Result<(), AlpcError> {
        let p = self.port_mut(port_id).ok_or(AlpcError::InvalidPort)?;
        if p.disconnected || p.closed {
            return Err(AlpcError::Disconnected);
        }
        p.disconnected = true;
        Ok(())
    }

    /// Tear down `port_id` when its last handle closes (or on `remove_port`).
    ///
    /// Marks the port closed and disconnected, wakes blocked receivers so they
    /// return `STATUS_PORT_CLOSED`, converts unreceived requests from this
    /// closing requester to `LPC_CANCELED` in place, marks held requests from
    /// this requester `Canceled` so the responder's next release returns
    /// `STATUS_REQUEST_CANCELED`, fails pending synchronous waiters whose
    /// responder is this port, converts unanswered async connects to
    /// `LPC_CANCELED`, and notifies the server's connection port with
    /// `LPC_PORT_CLOSED` (carrying the 8-byte client process creation time)
    /// when a `ClientComm` closes while its `ServerComm` is still open.
    pub fn close_port(&mut self, port_id: PortId) -> ClosedPort<W, H, S, I, C> {
        let mut wakes = Vec::new();
        let mut dropped_handles = Vec::new();
        let mut dropped_senders = Vec::new();
        let mut dropped_waiters = Vec::new();
        let (role, owner_create_time) = {
            let Some(p) = self.port_mut(port_id) else {
                return ClosedPort {
                    wakes,
                    dropped_handles,
                    dropped_senders,
                    dropped_waiters,
                };
            };
            if p.closed {
                return ClosedPort {
                    wakes,
                    dropped_handles,
                    dropped_senders,
                    dropped_waiters,
                };
            }
            p.closed = true;
            p.disconnected = true;
            (p.role, p.owner_create_time)
        };

        wakes.try_reserve(self.pending.len().saturating_add(2)).ok();
        // Wake any receive-only waiter blocked on `port_id` itself so it
        // observes `STATUS_PORT_CLOSED`.
        if wakes.try_reserve(1).is_ok() {
            wakes.push(Wake {
                port: Some(port_id),
                iocp: None,
                callback: None,
                waiter: None,
            });
        }

        // Process pending slots involving `port_id`:
        // - If `port_id` was the requester (`other_port`):
        //   - Queued non-connect request -> convert in place to `LPC_CANCELED`
        //     and remove slot.
        //   - Held non-connect request -> mark `Canceled` (keep tombstone so
        //     holder's reply returns `STATUS_REQUEST_CANCELED`).
        // - If `port_id` was the holder (`holder_port`):
        //   - Canceled tombstone -> remove slot.
        //   - Sync request/connect -> resolve `Disconnected` and wake waiter.
        //   - Async unanswered connect -> remove slot and queue `LPC_CANCELED`.
        //   - Async request -> remove slot.
        let mut unanswered_async_connects: Vec<(PortId, MessageId, usize, usize)> = Vec::new();
        let mut queued_to_cancel: Vec<(PortId, MessageId)> = Vec::new();
        let mut i = 0;
        while i < self.pending.len() {
            let is_holder = self.pending[i].holder_port == port_id;
            let is_other = self.pending[i].other_port == port_id;
            if !is_holder && !is_other {
                i += 1;
                continue;
            }
            if is_holder {
                if self.pending[i].phase == SlotPhase::Canceled {
                    let slot = self.pending.swap_remove(i);
                    if let Some(w) = slot.waiter
                        && dropped_waiters.try_reserve(1).is_ok()
                    {
                        dropped_waiters.push(w);
                    }
                    continue;
                }
                if self.pending[i].outcome.is_none() {
                    if !self.pending[i].is_sync {
                        let slot = self.pending.swap_remove(i);
                        if slot.is_connect && unanswered_async_connects.try_reserve(1).is_ok() {
                            unanswered_async_connects.push((
                                slot.other_port,
                                slot.id,
                                slot.message_context,
                                slot.callback_id,
                            ));
                        }
                        continue;
                    }
                    self.pending[i].phase = SlotPhase::Resolved;
                    self.pending[i].outcome = Some(ReplyOutcome::Disconnected);
                    let w = self.pending[i].waiter.take();
                    if wakes.try_reserve(1).is_ok() {
                        wakes.push(Wake {
                            port: None,
                            iocp: None,
                            callback: None,
                            waiter: w,
                        });
                    }
                }
                i += 1;
                continue;
            }
            // `is_other` (and `!is_holder`): requester is closing.
            if self.pending[i].outcome.is_none() {
                if !self.pending[i].is_connect && self.pending[i].phase == SlotPhase::Queued {
                    let slot = self.pending.swap_remove(i);
                    if let Some(w) = slot.waiter
                        && dropped_waiters.try_reserve(1).is_ok()
                    {
                        dropped_waiters.push(w);
                    }
                    if queued_to_cancel.try_reserve(1).is_ok() {
                        queued_to_cancel.push((slot.holder_port, slot.id));
                    }
                    continue;
                }
                if !self.pending[i].is_connect && self.pending[i].phase == SlotPhase::Held {
                    self.pending[i].phase = SlotPhase::Canceled;
                    self.pending[i].is_sync = false;
                    if let Some(w) = self.pending[i].waiter.take()
                        && dropped_waiters.try_reserve(1).is_ok()
                    {
                        dropped_waiters.push(w);
                    }
                    i += 1;
                    continue;
                }
                if !self.pending[i].is_sync {
                    self.pending.swap_remove(i);
                    continue;
                }
                self.pending[i].phase = SlotPhase::Resolved;
                self.pending[i].outcome = Some(ReplyOutcome::Disconnected);
                let w = self.pending[i].waiter.take();
                if wakes.try_reserve(1).is_ok() {
                    wakes.push(Wake {
                        port: None,
                        iocp: None,
                        callback: None,
                        waiter: w,
                    });
                }
            }
            i += 1;
        }
        for (hp, mid) in queued_to_cancel {
            self.convert_inbox_to_canceled(hp, mid, &mut dropped_handles, &mut dropped_senders);
        }
        self.enforce_canceled_slot_cap();

        // Notify peer on close.
        match role {
            PortRole::ClientComm { conn, state } => {
                let peer_server = match state {
                    ClientState::Connected(sp) => Some(sp),
                    ClientState::Connecting | ClientState::Refused => None,
                };
                // A server that closed its communication port first hears
                // nothing when the client later closes.
                let server_still_open = peer_server
                    .and_then(|sp| self.port(sp))
                    .is_some_and(|sp| !sp.closed);
                let ctx = peer_server
                    .and_then(|sp| self.port(sp))
                    .and_then(|sp| match sp.role {
                        PortRole::ServerComm { port_context, .. } => Some(port_context),
                        _ => None,
                    })
                    .unwrap_or(0);
                if let Some(sp_id) = peer_server
                    && let Some(sp) = self.port_mut(sp_id)
                {
                    sp.disconnected = true;
                }
                if server_still_open {
                    let msg_id = self.alloc_msg_id();
                    if let Some(c) = self.port_mut(conn)
                        && !c.closed
                        && c.inbox.try_reserve(1).is_ok()
                    {
                        let mut payload = Vec::new();
                        if payload.try_reserve_exact(8).is_ok() {
                            payload.extend_from_slice(&owner_create_time.to_le_bytes());
                        }
                        c.sequence_no = c.sequence_no.wrapping_add(1);
                        let seq = c.sequence_no;
                        c.queued_bytes = c.queued_bytes.saturating_add(payload.len());
                        let iocp = c.iocp.clone();
                        let cb = c.callback.clone();
                        c.inbox.push_back(Message {
                            id: msg_id,
                            msg_type: LPC_PORT_CLOSED,
                            data_info_offset: 0,
                            client_pid: 0,
                            client_tid: 0,
                            callback_id: 0,
                            port_context: ctx,
                            message_context: 0,
                            sequence: seq,
                            impersonation_level: 0,
                            source_port: port_id,
                            expects_reply: false,
                            payload,
                            view: None,
                            handle: None,
                            extra_handles: Vec::new(),
                            sender: S::default(),
                        });
                        if wakes.try_reserve(1).is_ok() {
                            wakes.push(Wake {
                                port: Some(conn),
                                iocp,
                                callback: cb,
                                waiter: None,
                            });
                        }
                    }
                }
            }
            PortRole::ServerComm { peer, .. } => {
                let peer_open = self.port(peer).is_some_and(|cp| !cp.closed);
                if let Some(cp) = self.port_mut(peer) {
                    cp.disconnected = true;
                }
                if peer_open {
                    let msg_id = self.alloc_msg_id();
                    if let Some(cp) = self.port_mut(peer)
                        && !cp.closed
                        && cp.inbox.try_reserve(1).is_ok()
                    {
                        let mut payload = Vec::new();
                        if payload.try_reserve_exact(8).is_ok() {
                            payload.extend_from_slice(&owner_create_time.to_le_bytes());
                        }
                        cp.sequence_no = cp.sequence_no.wrapping_add(1);
                        let seq = cp.sequence_no;
                        cp.queued_bytes = cp.queued_bytes.saturating_add(payload.len());
                        let iocp = cp.iocp.clone();
                        let cb = cp.callback.clone();
                        cp.inbox.push_back(Message {
                            id: msg_id,
                            msg_type: LPC_PORT_CLOSED,
                            data_info_offset: 0,
                            client_pid: 0,
                            client_tid: 0,
                            callback_id: 0,
                            port_context: 0,
                            message_context: 0,
                            sequence: seq,
                            impersonation_level: 0,
                            source_port: port_id,
                            expects_reply: false,
                            payload,
                            view: None,
                            handle: None,
                            extra_handles: Vec::new(),
                            sender: S::default(),
                        });
                        if wakes.try_reserve(1).is_ok() {
                            wakes.push(Wake {
                                port: Some(peer),
                                iocp,
                                callback: cb,
                                waiter: None,
                            });
                        }
                    }
                }
                // Wake/fail any client threads waiting on pending synchronous
                // requests sent through this server comm port; remove async
                // slots without posting bare IOCP packets.
                let mut i = 0;
                while i < self.pending.len() {
                    if self.pending[i].outcome.is_none()
                        && (self.pending[i].other_port == peer
                            || self.pending[i].holder_port == port_id)
                    {
                        if !self.pending[i].is_sync {
                            self.pending.swap_remove(i);
                            continue;
                        }
                        self.pending[i].phase = SlotPhase::Resolved;
                        self.pending[i].outcome = Some(ReplyOutcome::Disconnected);
                        let w = self.pending[i].waiter.take();
                        if wakes.try_reserve(1).is_ok() {
                            wakes.push(Wake {
                                port: None,
                                iocp: None,
                                callback: None,
                                waiter: w,
                            });
                        }
                    }
                    i += 1;
                }
            }
            PortRole::Connection => {
                // Deliver `LPC_CANCELED` to clients with unanswered async
                // connections on this closing connection port (Windows 10).
                for (client_port, msg_id, msg_ctx, cb_id) in unanswered_async_connects {
                    if let Some(cp) = self.port_mut(client_port)
                        && !cp.closed
                        && cp.inbox.try_reserve(1).is_ok()
                    {
                        cp.sequence_no = cp.sequence_no.wrapping_add(1);
                        let seq = cp.sequence_no;
                        let iocp = cp.iocp.clone();
                        let cb = cp.callback.clone();
                        cp.inbox.push_back(Message {
                            id: msg_id,
                            msg_type: LPC_CANCELED,
                            data_info_offset: 0,
                            client_pid: 0,
                            client_tid: 0,
                            callback_id: cb_id,
                            port_context: 0,
                            message_context: msg_ctx,
                            sequence: seq,
                            impersonation_level: 0,
                            source_port: port_id,
                            expects_reply: false,
                            payload: Vec::new(),
                            view: None,
                            handle: None,
                            extra_handles: Vec::new(),
                            sender: S::default(),
                        });
                        if wakes.try_reserve(1).is_ok() {
                            wakes.push(Wake {
                                port: Some(client_port),
                                iocp,
                                callback: cb,
                                waiter: None,
                            });
                        }
                    }
                }
                // Mark all child comm ports disconnected as well and fail
                // pending sync requests on them.
                let mut child_peers = Vec::new();
                for p in &mut self.ports {
                    match p.role {
                        PortRole::ClientComm { conn, .. } | PortRole::ServerComm { conn, .. }
                            if conn == port_id =>
                        {
                            p.disconnected = true;
                            if child_peers.try_reserve(1).is_ok() {
                                child_peers.push(p.id);
                            }
                        }
                        _ => {}
                    }
                }
                let mut i = 0;
                while i < self.pending.len() {
                    if self.pending[i].outcome.is_none()
                        && child_peers.contains(&self.pending[i].other_port)
                    {
                        if !self.pending[i].is_sync {
                            self.pending.swap_remove(i);
                            continue;
                        }
                        self.pending[i].phase = SlotPhase::Resolved;
                        self.pending[i].outcome = Some(ReplyOutcome::Disconnected);
                        let w = self.pending[i].waiter.take();
                        if wakes.try_reserve(1).is_ok() {
                            wakes.push(Wake {
                                port: None,
                                iocp: None,
                                callback: None,
                                waiter: w,
                            });
                        }
                    }
                    i += 1;
                }
            }
        }
        ClosedPort {
            wakes,
            dropped_handles,
            dropped_senders,
            dropped_waiters,
        }
    }

    /// Push a previously dequeued message back onto the front of `port_id`'s
    /// inbox (e.g. when `write_port_message` returned `STATUS_BUFFER_TOO_SMALL`
    /// so the caller can retry with a larger buffer without losing the message).
    /// Restores any matching `Held` slot back to `Queued`.
    pub fn requeue_front(&mut self, port_id: PortId, msg: Message<S, H>) -> Option<Message<S, H>> {
        let mid = msg.id;
        let expects = msg.expects_reply;
        let Some(p) = self.port_mut(port_id) else {
            return Some(msg);
        };
        if p.inbox.try_reserve(1).is_err() {
            return Some(msg);
        }
        p.queued_bytes = p.queued_bytes.saturating_add(msg.payload.len());
        p.inbox.push_front(msg);
        if expects
            && let Some(slot) = self
                .pending
                .iter_mut()
                .find(|s| s.id == mid && s.phase == SlotPhase::Held)
        {
            slot.phase = SlotPhase::Queued;
        }
        None
    }

    /// Permanently remove `port_id` from the engine (on object delete),
    /// returning the port's metadata `P`, wake notifications, IOCP/callback
    /// targets, and any unconsumed handles, senders, or waiters so the kernel
    /// can release all object references outside the engine lock.
    pub fn remove_port(&mut self, port_id: PortId) -> RemovedPort<P, S, W, H, I, C> {
        let ClosedPort {
            wakes,
            mut dropped_handles,
            mut dropped_senders,
            mut dropped_waiters,
        } = self.close_port(port_id);
        let mut dropped_iocp = None;
        let mut dropped_callback = None;
        let meta = if let Some(pos) = self.ports.iter().position(|p| p.id == port_id) {
            let mut removed = self.ports.swap_remove(pos);
            dropped_senders.try_reserve(removed.inbox.len()).ok();
            while let Some(msg) = removed.inbox.pop_front() {
                if let Some(ht) = msg.handle
                    && dropped_handles.try_reserve(1).is_ok()
                {
                    dropped_handles.push(ht);
                }
                if dropped_handles.try_reserve(msg.extra_handles.len()).is_ok() {
                    dropped_handles.extend(msg.extra_handles);
                }
                if dropped_senders.try_reserve(1).is_ok() {
                    dropped_senders.push(msg.sender);
                }
            }
            dropped_iocp = removed.iocp.take();
            dropped_callback = removed.callback.take();
            Some(removed.meta)
        } else {
            None
        };
        // Drain any orphaned resolved/canceled pending slots targeting `port_id`.
        // Note: a `SlotPhase::Canceled` tombstone belongs to `holder_port` (the
        // server holding the message) so `remove_port(other_port)` must leave it
        // intact for the holder's next release to observe `RequestCanceled`.
        let mut i = 0;
        while i < self.pending.len() {
            let drop_slot = (self.pending[i].other_port == port_id
                && self.pending[i].phase != SlotPhase::Canceled
                && (self.pending[i].outcome.is_some() || !self.pending[i].is_sync))
                || (self.pending[i].holder_port == port_id
                    && self.pending[i].phase == SlotPhase::Canceled);
            if drop_slot {
                let slot = self.pending.swap_remove(i);
                if let Some(w) = slot.waiter
                    && dropped_waiters.try_reserve(1).is_ok()
                {
                    dropped_waiters.push(w);
                }
                if let Some(ReplyOutcome::Replied(msg)) = slot.outcome {
                    if let Some(ht) = msg.handle
                        && dropped_handles.try_reserve(1).is_ok()
                    {
                        dropped_handles.push(ht);
                    }
                    if dropped_handles.try_reserve(msg.extra_handles.len()).is_ok() {
                        dropped_handles.extend(msg.extra_handles);
                    }
                    if dropped_senders.try_reserve(1).is_ok() {
                        dropped_senders.push(msg.sender);
                    }
                }
            } else {
                i += 1;
            }
        }
        if self.ports.is_empty() {
            self.ports.shrink_to_fit();
        } else if self.ports.capacity() > 4 && self.ports.len() * 2 <= self.ports.capacity() {
            let target = self.ports.len().max(4);
            self.ports.shrink_to(target);
        }
        if self.pending.is_empty() {
            self.pending.shrink_to_fit();
        }
        RemovedPort {
            meta,
            wakes,
            dropped_handles,
            dropped_senders,
            dropped_waiters,
            dropped_iocp,
            dropped_callback,
        }
    }
}

/// The bits of a message's `Type` that are its user-mode sender's to set,
/// as Windows 10 was measured to hand them on: `LPC_NO_IMPERSONATE` and
/// the low four bits of the high byte.
const SENDER_TYPE_BITS: u16 = 0x4F00;

/// The `Type` a receiver is handed for a message a user-mode caller sent,
/// which wrote `written` there: a request when `expects_reply`, a datagram
/// otherwise, with the bits that are the sender's to set (`0x4F00`).
///
/// Requests on `PortKind::Alpc` always carry `LPC_CONTINUATION_REQUIRED`
/// (`0x2001`), while requests on `PortKind::Lpc` do not (`0x0001`).
pub const fn user_message_type(written: u16, expects_reply: bool, kind: PortKind) -> u16 {
    let senders = written & SENDER_TYPE_BITS;
    if expects_reply {
        let cont = match kind {
            PortKind::Alpc => LPC_CONTINUATION_REQUIRED,
            PortKind::Lpc => 0,
        };
        LPC_REQUEST | cont | senders
    } else {
        LPC_DATAGRAM | senders
    }
}

/// The `Type` a receiver is handed for an `LPC_REPLY` (`0x0002`), preserving
/// the sender's `0x4F00` bits as measured on Windows 10.
pub const fn reply_message_type(written: u16) -> u16 {
    LPC_REPLY | (written & SENDER_TYPE_BITS)
}

/// Keep `LPC_CANCELED` and `LPC_CONNECTION_REPLY` referenced for completeness.
pub const _USED_CONSTS: (u16, u16) = (LPC_CANCELED, LPC_CONNECTION_REPLY);

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    type TestEngine = Engine<(), (), usize>;

    #[test]
    fn a_marked_connection_request_reaches_the_server_as_the_kernels() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 4096).unwrap();
        let ask = |eng: &mut TestEngine, pid| {
            eng.begin_connect(
                conn,
                pid,
                pid + 4,
                Vec::new(),
                None,
                &mut None,
                0,
                4096,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap()
        };
        let (_, from_process, _) = ask(&mut eng, 100);
        let (_, from_driver, _) = ask(&mut eng, 4);
        eng.mark_kernel_mode(conn, from_driver);
        // A message that is not on the port marks nothing.
        eng.mark_kernel_mode(conn, MessageId(0xFFFF));

        let first = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(first.id, from_process);
        assert_eq!(
            first.msg_type,
            LPC_CONNECTION_REQUEST | LPC_CONTINUATION_REQUIRED
        );
        let second = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(second.id, from_driver);
        assert_eq!(
            second.msg_type,
            LPC_CONNECTION_REQUEST | LPC_CONTINUATION_REQUIRED | LPC_KERNELMODE_MESSAGE
        );
        // The mark does not hide the request from the accept that names it.
        let (server, _) = eng
            .accept_connect(conn, from_driver, true, 0, Vec::new(), None, 0, 4096)
            .unwrap();
        assert!(server.is_some());
    }

    #[test]
    fn a_kernel_mode_datagram_preserves_its_flag() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 4096).unwrap();
        let mut no_handle = None;
        let mut no_waiter = None;
        let mut no_sender = ();
        let (info, _) = eng
            .send_message(
                conn,
                LPC_KERNELMODE_MESSAGE,
                0,
                4,
                8,
                0,
                vec![1, 2, 3, 4],
                None,
                &mut no_handle,
                false,
                &mut no_waiter,
                SECURITY_IMPERSONATION,
                &mut no_sender,
            )
            .unwrap();
        let rx = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(rx.id, info.msg_id);
        assert_eq!(rx.msg_type, LPC_DATAGRAM | LPC_KERNELMODE_MESSAGE);
    }

    #[test]
    fn a_user_mode_sender_does_not_type_its_message() {
        use nk_ntabi::alpc::{LPC_CLIENT_DIED, LPC_KERNELMODE_MESSAGE, LPC_NO_IMPERSONATE};
        // Whatever kind the sender wrote, the receiver is handed a
        // request or a datagram, as the send was. ALPC requests always carry
        // `LPC_CONTINUATION_REQUIRED` (0x2001); legacy LPC requests do not (0x0001).
        for written in [
            0,
            LPC_REQUEST,
            LPC_REPLY,
            LPC_DATAGRAM,
            LPC_PORT_CLOSED,
            LPC_CLIENT_DIED,
            LPC_CONNECTION_REQUEST,
            LPC_CONNECTION_REPLY,
            LPC_CANCELED,
            0x00FF,
        ] {
            assert_eq!(
                user_message_type(written, true, PortKind::Alpc),
                LPC_REQUEST | LPC_CONTINUATION_REQUIRED
            );
            assert_eq!(user_message_type(written, true, PortKind::Lpc), LPC_REQUEST);
            assert_eq!(
                user_message_type(written, false, PortKind::Alpc),
                LPC_DATAGRAM
            );
        }
        // A message is not marked a driver's by its sender.
        for written in [
            LPC_KERNELMODE_MESSAGE,
            LPC_KERNELMODE_MESSAGE | LPC_REQUEST,
            LPC_KERNELMODE_MESSAGE | LPC_PORT_CLOSED,
            0x1000,
        ] {
            assert_eq!(
                user_message_type(written, true, PortKind::Alpc),
                LPC_REQUEST | LPC_CONTINUATION_REQUIRED
            );
            assert_eq!(user_message_type(written, true, PortKind::Lpc), LPC_REQUEST);
            assert_eq!(
                user_message_type(written, false, PortKind::Alpc),
                LPC_DATAGRAM
            );
        }
        // The bits Windows hands on from the sender are handed on.
        assert_eq!(
            user_message_type(LPC_NO_IMPERSONATE, false, PortKind::Alpc),
            LPC_NO_IMPERSONATE | LPC_DATAGRAM
        );
        assert_eq!(
            user_message_type(0x0100, true, PortKind::Alpc),
            0x0100 | LPC_CONTINUATION_REQUIRED | LPC_REQUEST
        );
        assert_eq!(
            user_message_type(0xFFFF, false, PortKind::Alpc),
            0x4F00 | LPC_DATAGRAM
        );
        // Replies preserve sender's 0x4F00 bits only.
        assert_eq!(reply_message_type(0xFFFF), 0x4F00 | LPC_REPLY);
        assert_eq!(reply_message_type(0), LPC_REPLY);
        // "Continuation required" comes off a datagram and legacy LPC request.
        assert_eq!(
            user_message_type(
                LPC_CONTINUATION_REQUIRED | LPC_DATAGRAM,
                false,
                PortKind::Alpc
            ),
            LPC_DATAGRAM
        );
        assert_eq!(
            user_message_type(LPC_CONTINUATION_REQUIRED | LPC_REQUEST, true, PortKind::Lpc),
            LPC_REQUEST
        );
    }

    #[test]
    fn connect_accept_request_reply_and_disconnect_lifecycle() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 4096).unwrap();
        eng.associate_iocp(conn, &mut Some((0x1111, 0x2222)))
            .unwrap();

        // Client initiates connect with payload.
        let mut w_conn = Some(0xA000);
        let (client, conn_mid, wake) = eng
            .begin_connect(
                conn,
                100,
                104,
                b"hello-sm".to_vec(),
                None,
                &mut w_conn,
                0,
                4096,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert!(w_conn.is_none());
        assert_eq!(wake.port, Some(conn));
        assert_eq!(wake.iocp, Some((0x1111, 0x2222)));

        // Server receives LPC_CONNECTION_REQUEST (0x200a on ALPC) on conn port.
        let req = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(req.id, conn_mid);
        assert_eq!(
            req.msg_type,
            LPC_CONNECTION_REQUEST | LPC_CONTINUATION_REQUIRED
        );
        assert_eq!(req.payload, b"hello-sm");
        assert_eq!((req.client_pid, req.client_tid), (100, 104));

        // Server accepts connection with PortContext = 0xCAFE.
        let (srv_opt, wake_acc) = eng
            .accept_connect(
                conn,
                conn_mid,
                true,
                0xCAFE,
                b"welcome".to_vec(),
                None,
                0,
                4096,
            )
            .unwrap();
        let srv = srv_opt.unwrap();
        assert_eq!(wake_acc.waiter, Some(0xA000));
        assert_eq!(
            eng.take_reply(conn_mid),
            Some(ReplyOutcome::Accepted {
                server_comm: srv,
                payload: b"welcome".to_vec(),
                view: None,
            })
        );

        // Client sends synchronous request.
        let mut w_req = Some(0xB000);
        let (req_info, wake_req) = eng
            .send_message(
                client,
                LPC_REQUEST,
                0,
                100,
                104,
                0,
                b"ping".to_vec(),
                None,
                &mut None,
                true,
                &mut w_req,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let req_mid = req_info.msg_id;
        assert_ne!(req_info.callback_id, 0);
        assert_eq!(wake_req.port, Some(conn));
        assert_eq!(wake_req.iocp, Some((0x1111, 0x2222)));

        // Server receives request with PortContext = 0xCAFE.
        let srv_msg = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(srv_msg.id, req_mid);
        assert_eq!(srv_msg.port_context, 0xCAFE);
        assert_eq!(srv_msg.payload, b"ping");
        assert!(eng.is_pending_reply(conn, req_mid));
        assert!(eng.is_pending_reply(srv, req_mid));

        // Server replies via conn port.
        let wake_rep = eng
            .send_reply(
                conn,
                req_mid,
                0,
                4,
                8,
                b"pong".to_vec(),
                None,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert_eq!(wake_rep.waiter, Some(0xB000));
        let Some(ReplyOutcome::Replied(rep)) = eng.take_reply(req_mid) else {
            panic!("expected reply");
        };
        assert_eq!(rep.msg_type, LPC_REPLY);
        assert_eq!(rep.callback_id, req_info.callback_id as usize);
        assert_eq!(rep.payload, b"pong");

        // Client closes -> wakes client, sends LPC_PORT_CLOSED (with 8-byte
        // creation time) to conn, and marks peer server disconnected.
        eng.set_owner_create_time(client, 0x01DB_1234_5678_9ABCu64 as i64);
        let closed_res = eng.close_port(client);
        assert!(closed_res.wakes.iter().any(|w| w.port == Some(conn)));
        assert!(closed_res.wakes.iter().any(|w| w.port == Some(client)));
        let closed = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(closed.msg_type, LPC_PORT_CLOSED);
        assert_eq!(closed.port_context, 0xCAFE);
        assert_eq!(closed.client_pid, 0);
        assert_eq!(closed.client_tid, 0);
        assert_eq!(
            closed.payload,
            (0x01DB_1234_5678_9ABCu64 as i64).to_le_bytes()
        );
        assert_eq!(eng.try_receive(client), Err(AlpcError::PortClosed));
        assert_eq!(eng.try_receive(srv), Ok(None));
        assert!(eng.is_disconnected(srv));
        assert!(!eng.is_closed(srv));
    }

    #[test]
    fn cancel_and_disconnect_wake_blocked_senders() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        let (client, cmid, _) = eng
            .begin_connect(
                conn,
                1,
                2,
                vec![],
                None,
                &mut Some(0x10),
                0,
                1024,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let _ = eng
            .accept_connect(conn, cmid, true, 0, vec![], None, 0, 1024)
            .unwrap();
        let _ = eng.take_reply(cmid);

        // Cancel a pending queued request: server's inbox entry turns into LPC_CANCELED.
        let (m1_info, _) = eng
            .send_message(
                client,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"a".to_vec(),
                None,
                &mut None,
                true,
                &mut Some(0x20),
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let m1 = m1_info.msg_id;
        let (outcome, w, dropped, _) = eng.cancel_message(client, m1).unwrap();
        assert_eq!(outcome, CancelOutcome::Canceled);
        assert_eq!(w.waiter, Some(0x20));
        assert!(dropped.is_empty());
        assert_eq!(eng.take_reply(m1), Some(ReplyOutcome::Canceled));
        let canceled_notice = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(canceled_notice.msg_type, LPC_CANCELED);
        assert_eq!(canceled_notice.id, m1);
        assert_eq!(canceled_notice.callback_id, m1_info.callback_id as usize);
        assert!(canceled_notice.payload.is_empty());

        // Disconnect while a second request is pending.
        let (m2_info, _) = eng
            .send_message(
                client,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"b".to_vec(),
                None,
                &mut None,
                true,
                &mut Some(0x30),
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let m2 = m2_info.msg_id;
        let closed = eng.close_port(conn);
        assert!(closed.wakes.iter().any(|w| w.waiter == Some(0x30)));
        assert_eq!(eng.take_reply(m2), Some(ReplyOutcome::Disconnected));
    }

    #[test]
    fn refused_connection_returns_refused_payload() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        let (_client, cmid, _) = eng
            .begin_connect(
                conn,
                1,
                2,
                b"ask".to_vec(),
                None,
                &mut Some(0x40),
                0,
                1024,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let (srv, wake) = eng
            .accept_connect(conn, cmid, false, 0, b"denied".to_vec(), None, 0, 1024)
            .unwrap();
        assert!(srv.is_none());
        assert_eq!(wake.waiter, Some(0x40));
        assert_eq!(
            eng.take_reply(cmid),
            Some(ReplyOutcome::Refused {
                payload: b"denied".to_vec()
            })
        );
    }

    #[test]
    fn inbox_quota_rejects_excess_messages_and_bytes() {
        let mut eng = TestEngine::new();
        let conn = eng
            .create_connection_port_with_limits(0, 64, 2, 100)
            .unwrap();
        let (client, cmid, _) = eng
            .begin_connect(
                conn,
                1,
                2,
                vec![],
                None,
                &mut Some(0x10),
                0,
                64,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let _ = eng
            .accept_connect(conn, cmid, true, 0, vec![], None, 0, 64)
            .unwrap();
        let _ = eng.take_reply(cmid);

        eng.send_message(
            client,
            LPC_DATAGRAM,
            0,
            1,
            2,
            0,
            vec![0xAA; 40],
            None,
            &mut None,
            false,
            &mut None,
            SECURITY_IMPERSONATION,
            &mut (),
        )
        .unwrap();
        eng.send_message(
            client,
            LPC_DATAGRAM,
            0,
            1,
            2,
            0,
            vec![0xBB; 40],
            None,
            &mut None,
            false,
            &mut None,
            SECURITY_IMPERSONATION,
            &mut (),
        )
        .unwrap();
        assert_eq!(
            eng.send_message(
                client,
                LPC_DATAGRAM,
                0,
                1,
                2,
                0,
                vec![0xCC; 1],
                None,
                &mut None,
                false,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            ),
            Err(AlpcError::QuotaExceeded)
        );
        let _ = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(
            eng.send_message(
                client,
                LPC_DATAGRAM,
                0,
                1,
                2,
                0,
                vec![0xDD; 64],
                None,
                &mut None,
                false,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            ),
            Err(AlpcError::QuotaExceeded)
        );
        eng.send_message(
            client,
            LPC_DATAGRAM,
            0,
            1,
            2,
            0,
            vec![0xEE; 60],
            None,
            &mut None,
            false,
            &mut None,
            SECURITY_IMPERSONATION,
            &mut (),
        )
        .unwrap();
    }

    #[test]
    fn cancel_and_remove_port_return_dropped_handle_transfers() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        let (client, cmid, _) = eng
            .begin_connect(
                conn,
                1,
                2,
                vec![],
                None,
                &mut Some(0x10),
                0,
                1024,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let _ = eng
            .accept_connect(conn, cmid, true, 0, vec![], None, 0, 1024)
            .unwrap();
        let _ = eng.take_reply(cmid);

        let h1 = HandleTransfer {
            object_body: 0xDEAD_1000,
            object_type: 1,
            granted_access: 0x1,
        };
        let (m1_info, _) = eng
            .send_message(
                client,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"h1".to_vec(),
                None,
                &mut Some(h1),
                true,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let (_, _, dropped1, _) = eng.cancel_message(client, m1_info.msg_id).unwrap();
        assert_eq!(dropped1, vec![h1]);

        let h2 = HandleTransfer {
            object_body: 0xDEAD_2000,
            object_type: 2,
            granted_access: 0x3,
        };
        let _ = eng
            .send_message(
                client,
                LPC_DATAGRAM,
                0,
                1,
                2,
                0,
                b"h2".to_vec(),
                None,
                &mut Some(h2),
                false,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let removed = eng.remove_port(conn);
        assert_eq!(removed.dropped_handles, vec![h2]);
    }

    #[test]
    fn section_and_server_group_authorization_rejects_unrelated_ports() {
        let mut eng = TestEngine::new();
        let conn_a = eng.create_connection_port(0, 1024).unwrap();
        let conn_b = eng.create_connection_port(0, 1024).unwrap();
        let (client_a, cmid_a, _) = eng
            .begin_connect(
                conn_a,
                1,
                2,
                vec![],
                None,
                &mut Some(0x10),
                0,
                1024,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn_a).unwrap();
        let (srv_a, _) = eng
            .accept_connect(conn_a, cmid_a, true, 0, vec![], None, 0, 1024)
            .unwrap();
        let srv_a = srv_a.unwrap();

        assert!(eng.same_server_group(conn_a, srv_a));
        assert!(eng.same_server_group(srv_a, conn_a));
        assert!(!eng.same_server_group(conn_b, conn_a));
        assert!(!eng.same_server_group(conn_b, srv_a));
        assert!(!eng.same_server_group(client_a, conn_a));

        assert!(eng.can_use_section(client_a, conn_a));
        assert!(eng.can_use_section(client_a, srv_a));
        assert!(eng.can_use_section(srv_a, client_a));
        assert!(eng.can_use_section(conn_a, client_a));
        assert!(!eng.can_use_section(conn_b, client_a));
        assert!(!eng.can_use_section(conn_b, conn_a));
        assert!(!eng.can_use_section(client_a, conn_b));
    }

    /// As Windows 10 answers `NtAlpcSendWaitReceivePort` on a port made
    /// by `NtAlpcCreatePort`, from user mode: the message is queued on
    /// that port, whether or not a client is connected to it, and no
    /// client receives it.
    #[test]
    fn send_on_a_connection_port_reaches_its_own_queue() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        let (info, wake) = eng
            .send_message(
                conn,
                0,
                0,
                1,
                2,
                0,
                b"alone".to_vec(),
                None,
                &mut None,
                false,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert_eq!(wake.port, Some(conn));
        let received = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(received.id, info.msg_id);
        assert_eq!(received.msg_type, LPC_DATAGRAM);
        assert_eq!(received.payload, b"alone");
        assert!(eng.try_receive(conn).unwrap().is_none());

        let (client, request, _) = eng
            .begin_connect(
                conn,
                100,
                104,
                Vec::new(),
                None,
                &mut Some(7),
                0,
                1024,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert_eq!(eng.try_receive(conn).unwrap().unwrap().id, request);
        eng.accept_connect(conn, request, true, 0, Vec::new(), None, 0, 1024)
            .unwrap();
        let (info, wake) = eng
            .send_message(
                conn,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"with a client".to_vec(),
                None,
                &mut None,
                true,
                &mut Some(11),
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert_eq!(wake.port, Some(conn));
        assert!(eng.try_receive(client).unwrap().is_none());
        let received = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(received.id, info.msg_id);
        assert_eq!(received.payload, b"with a client");
    }

    #[test]
    fn port_info_impersonation_defaults_and_authorization_edges() {
        let mut eng = TestEngine::default();
        // max_message_len == 0 defaults to 65536.
        let conn = eng.create_connection_port(0x10, 0).unwrap();
        assert_eq!(
            eng.basic_info(conn),
            Ok((0x10 | ALPC_PORFLG_ALLOW_LPC_REQUESTS, 0, 0, 65536))
        );
        assert_eq!(eng.basic_info(PortId(999)), Err(AlpcError::InvalidPort));
        assert!(!eng.has_messages(conn));
        assert!(!eng.has_messages(PortId(999)));
        assert!(!eng.is_disconnected(conn));
        assert!(eng.is_disconnected(PortId(999)));

        // same_server_group & can_use_section edge cases (same port and unknown ports).
        assert!(eng.same_server_group(conn, conn));
        assert!(!eng.same_server_group(PortId(999), conn));
        assert!(!eng.same_server_group(conn, PortId(999)));
        assert!(eng.can_use_section(conn, conn));
        assert!(!eng.can_use_section(PortId(999), conn));
        assert!(!eng.can_use_section(conn, PortId(999)));
        assert!(!eng.is_pending_reply(PortId(999), MessageId(1)));

        // set_impersonation_level clamps > 3 and ignores unknown ports.
        eng.set_impersonation_level(conn, 9);
        eng.set_impersonation_level(PortId(999), 1);

        // begin_connect with max_message_len == 0 inherits conn max; payload > eff_max fails.
        assert_eq!(
            eng.begin_connect(
                conn,
                1,
                2,
                vec![0; 17],
                None,
                &mut Some(1),
                0,
                16,
                SECURITY_IMPERSONATION,
                &mut (),
            ),
            Err(AlpcError::MessageTooLong)
        );
        let (client, cmid, _) = eng
            .begin_connect(
                conn,
                1,
                2,
                b"hi".to_vec(),
                None,
                &mut Some(0x10),
                0,
                0,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert!(eng.has_messages(conn));
        let _ = eng.try_receive(conn).unwrap();
        assert!(!eng.has_messages(conn));

        // begin_connect onto a non-Connection port returns Disconnected.
        assert_eq!(
            eng.begin_connect(
                client,
                1,
                2,
                vec![],
                None,
                &mut Some(1),
                0,
                64,
                SECURITY_IMPERSONATION,
                &mut (),
            ),
            Err(AlpcError::Disconnected)
        );

        // accept_connect with max_message_len == 0 inherits conn max.
        let (srv, _) = eng
            .accept_connect(conn, cmid, true, 0xBEEF, vec![], None, 0x20, 0)
            .unwrap();
        let srv = srv.unwrap();
        assert_eq!(eng.basic_info(srv), Ok((0x20, 0, 0xBEEF, 65536)));
        assert_eq!(eng.basic_info(client), Ok((0, 0, 0, 65536)));
        let _ = eng.take_reply(cmid);

        // begin_connect quota rejection on a small-quota connection port.
        let tight = eng
            .create_connection_port_with_limits(0, 32, 1, 32)
            .unwrap();
        let _ = eng
            .begin_connect(
                tight,
                1,
                2,
                vec![1; 8],
                None,
                &mut Some(1),
                0,
                32,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert_eq!(
            eng.begin_connect(
                tight,
                1,
                2,
                vec![2; 8],
                None,
                &mut Some(2),
                0,
                32,
                SECURITY_IMPERSONATION,
                &mut (),
            ),
            Err(AlpcError::QuotaExceeded)
        );
    }

    #[test]
    fn server_comm_messaging_default_types_abandon_and_cleanup() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 64).unwrap();
        let (client, cmid, _) = eng
            .begin_connect(
                conn,
                1,
                2,
                vec![],
                None,
                &mut Some(1),
                ALPC_PORFLG_ALLOW_LPC_REQUESTS,
                64,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let (srv, _) = eng
            .accept_connect(conn, cmid, true, 0x42, vec![], None, 0, 64)
            .unwrap();
        let srv = srv.unwrap();
        let _ = eng.take_reply(cmid);

        // msg_type == 0 defaults to 0x2001 on ALPC when expects_reply, LPC_DATAGRAM otherwise.
        let (req_info, _) = eng
            .send_message(
                client,
                0,
                0,
                1,
                2,
                0,
                b"req".to_vec(),
                None,
                &mut None,
                true,
                &mut Some(0x50),
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let req_id = req_info.msg_id;
        let m = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(m.msg_type, LPC_REQUEST | LPC_CONTINUATION_REQUIRED);
        // Server replies using its ServerComm port (not conn).
        let h_reply = HandleTransfer {
            object_body: 0xFACE_0001,
            object_type: 3,
            granted_access: 0xF,
        };
        let wake_r = eng
            .send_reply(
                srv,
                req_id,
                0,
                4,
                8,
                b"ok".to_vec(),
                None,
                &mut Some(h_reply),
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert_eq!(wake_r.waiter, Some(0x50));

        // Client sends datagram with msg_type == 0 -> LPC_DATAGRAM.
        let (dg_info, _) = eng
            .send_message(
                client,
                0,
                0,
                1,
                2,
                0,
                b"dg".to_vec(),
                None,
                &mut None,
                false,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let dg_id = dg_info.msg_id;
        let dg = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(dg.msg_type, LPC_DATAGRAM);
        // Canceling a datagram id fails with InvalidMessage.
        assert_eq!(
            eng.cancel_message(client, dg_id),
            Err(AlpcError::InvalidMessage)
        );

        // MessageTooLong check.
        assert_eq!(
            eng.send_message(
                client,
                0,
                0,
                1,
                2,
                0,
                vec![0; 65],
                None,
                &mut None,
                false,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            ),
            Err(AlpcError::MessageTooLong)
        );

        // ServerComm sends a synchronous request to ClientComm; test abandon_pending.
        let (sreq1_info, _) = eng
            .send_message(
                srv,
                0,
                0,
                4,
                8,
                0,
                b"cb1".to_vec(),
                None,
                &mut None,
                true,
                &mut Some(0x60),
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let sreq1 = sreq1_info.msg_id;
        let cmsg = eng.try_receive(client).unwrap().unwrap();
        assert_eq!(cmsg.id, sreq1);
        assert_eq!(cmsg.msg_type, LPC_REQUEST | LPC_CONTINUATION_REQUIRED);
        let ab1 = eng.abandon_pending(sreq1);
        assert_eq!(ab1.outcome, None);
        assert_eq!(ab1.waiter, Some(0x60));
        let ab_none = eng.abandon_pending(MessageId(9999));
        assert_eq!(ab_none.outcome, None);
        assert_eq!(ab_none.waiter, None);

        // Second ServerComm -> ClientComm request remains pending across remove_port(client).
        let (sreq2_info, _) = eng
            .send_message(
                srv,
                0,
                0,
                4,
                8,
                0,
                b"cb2".to_vec(),
                None,
                &mut None,
                true,
                &mut Some(0x70),
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let sreq2 = sreq2_info.msg_id;
        let removed_client = eng.remove_port(client);
        assert_eq!(removed_client.dropped_handles, vec![h_reply]);
        assert_eq!(
            eng.send_message(
                srv,
                0,
                0,
                4,
                8,
                0,
                b"x".to_vec(),
                None,
                &mut None,
                false,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            ),
            Err(AlpcError::Disconnected)
        );
        assert!(eng.close_port(PortId(999)).wakes.is_empty());
        assert_eq!(eng.disconnect_port(srv), Err(AlpcError::Disconnected));
        let _ = eng.abandon_pending(sreq2);
        let _ = eng.remove_port(srv);
        let _ = eng.remove_port(conn);

        // Separate lifecycle: close_port(ServerComm) marks peer ClientComm
        // disconnected without sending LPC_PORT_CLOSED when client closes later,
        // and close_port(Connection) wakes pending ServerComm child waiters.
        let conn2 = eng.create_connection_port(0, 64).unwrap();
        let (c1, m1, _) = eng
            .begin_connect(
                conn2,
                1,
                2,
                vec![],
                None,
                &mut Some(1),
                0,
                64,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn2).unwrap();
        let (s1, _) = eng
            .accept_connect(conn2, m1, true, 0, vec![], None, 0, 64)
            .unwrap();
        let s1 = s1.unwrap();
        let _ = eng.take_reply(m1);
        let w_srv = eng.close_port(s1).wakes;
        assert!(w_srv.iter().any(|w| w.port == Some(s1)));
        assert!(w_srv.iter().any(|w| w.port == Some(c1)));
        let cli_closed = eng.try_receive(c1).unwrap().unwrap();
        assert_eq!(cli_closed.msg_type, LPC_PORT_CLOSED);
        assert_eq!(cli_closed.payload.len(), 8);
        assert!(eng.is_disconnected(c1));
        assert_eq!(
            eng.send_message(
                c1,
                0,
                0,
                1,
                2,
                0,
                b"x".to_vec(),
                None,
                &mut None,
                false,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            ),
            Err(AlpcError::Disconnected)
        );
        // Client closes after server closed ServerComm: conn2 hears nothing.
        let _ = eng.close_port(c1);
        assert!(eng.try_receive(conn2).unwrap().is_none());

        let (c2, m2, _) = eng
            .begin_connect(
                conn2,
                1,
                2,
                vec![],
                None,
                &mut Some(2),
                ALPC_PORFLG_ALLOW_LPC_REQUESTS,
                64,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn2).unwrap();
        let (s2, _) = eng
            .accept_connect_any(m2, true, 0, vec![], None, 0, 64)
            .unwrap();
        let s2 = s2.unwrap();
        let _ = eng.take_reply(m2);
        let (child_req_info, _) = eng
            .send_message(
                s2,
                0,
                0,
                4,
                8,
                0,
                b"hi".to_vec(),
                None,
                &mut None,
                true,
                &mut Some(0x88),
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let w_conn = eng.close_port(conn2).wakes;
        assert!(w_conn.iter().any(|w| w.waiter == Some(0x88)));
        assert_eq!(
            eng.take_reply(child_req_info.msg_id),
            Some(ReplyOutcome::Disconnected)
        );
        let _ = eng.remove_port(c1);
        let _ = eng.remove_port(s1);
        let _ = eng.remove_port(c2);
        let _ = eng.remove_port(s2);
        let _ = eng.remove_port(conn2);
    }

    #[test]
    fn cancel_message_enforces_port_ownership() {
        let mut eng = TestEngine::new();
        let conn_a = eng.create_connection_port(0, 256).unwrap();
        let conn_b = eng.create_connection_port(0, 256).unwrap();
        let (client_a, m_ca, _) = eng
            .begin_connect(
                conn_a,
                10,
                11,
                vec![],
                None,
                &mut Some(1),
                0,
                256,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn_a).unwrap();
        let (srv_a, _) = eng
            .accept_connect(conn_a, m_ca, true, 0, vec![], None, 0, 256)
            .unwrap();
        let srv_a = srv_a.unwrap();
        let _ = eng.take_reply(m_ca);

        let (client_b, m_cb, _) = eng
            .begin_connect(
                conn_b,
                20,
                21,
                vec![],
                None,
                &mut Some(2),
                0,
                256,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn_b).unwrap();
        let (srv_b, _) = eng
            .accept_connect(conn_b, m_cb, true, 0, vec![], None, 0, 256)
            .unwrap();
        let _ = srv_b.unwrap();
        let _ = eng.take_reply(m_cb);

        let (msg_a_info, _) = eng
            .send_message(
                client_a,
                LPC_REQUEST,
                0,
                10,
                11,
                0,
                b"secret".to_vec(),
                None,
                &mut None,
                true,
                &mut Some(0xA1),
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let msg_a = msg_a_info.msg_id;

        // Unrelated ports (client_b, conn_b) must fail with AccessDenied.
        assert_eq!(
            eng.cancel_message(client_b, msg_a),
            Err(AlpcError::AccessDenied)
        );
        assert_eq!(
            eng.cancel_message(conn_b, msg_a),
            Err(AlpcError::AccessDenied)
        );
        // Message must still be intact in conn_a's inbox and pending.
        assert!(eng.has_messages(conn_a));
        assert!(eng.is_pending_reply(srv_a, msg_a));

        // The server group (srv_a) CAN cancel queued msg_a.
        let (outcome, w, _, _) = eng.cancel_message(srv_a, msg_a).unwrap();
        assert_eq!(outcome, CancelOutcome::Canceled);
        assert_eq!(w.waiter, Some(0xA1));
        assert_eq!(eng.take_reply(msg_a), Some(ReplyOutcome::Canceled));
        let notice = eng.try_receive(conn_a).unwrap().unwrap();
        assert_eq!(notice.msg_type, LPC_CANCELED);
        assert_eq!(notice.id, msg_a);
    }

    #[test]
    fn async_request_reply_delivers_to_client_inbox_and_iocp_with_context() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        let (client, cmid, _) = eng
            .begin_connect(
                conn,
                10,
                11,
                vec![],
                None,
                &mut Some(1),
                0,
                1024,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let (srv, _) = eng
            .accept_connect(conn, cmid, true, 0xCAFE, vec![], None, 0, 1024)
            .unwrap();
        let srv = srv.unwrap();
        let _ = eng.take_reply(cmid);
        eng.associate_iocp(client, &mut Some((0x5555, 0x6666)))
            .unwrap();

        // Client sends an async request (`expects_reply = true, waiter = None`)
        // with a per-message `MessageContext` and SecurityIdentification clamp.
        let (info, wake_req) = eng
            .send_message(
                client,
                LPC_REQUEST,
                0,
                10,
                11,
                0xABCD,
                b"async-req".to_vec(),
                None,
                &mut None,
                true,
                &mut None,
                1,
                &mut (),
            )
            .unwrap();
        let mid = info.msg_id;
        assert_eq!(wake_req.port, Some(conn));

        let req = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(req.id, mid);
        assert_eq!(req.impersonation_level, 1);
        assert_eq!(req.message_context, 0xABCD);
        assert_eq!(req.callback_id, info.callback_id as usize);

        // Server replies; client wakes via inbox + IOCP with preserved `MessageContext` & `CallbackId`.
        let wake_rep = eng
            .send_reply(
                srv,
                mid,
                0x4300,
                1,
                2,
                b"async-rep".to_vec(),
                None,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert_eq!(wake_rep.port, Some(client));
        assert_eq!(wake_rep.iocp, Some((0x5555, 0x6666)));
        assert_eq!(wake_rep.waiter, None);

        let rep = eng.try_receive(client).unwrap().unwrap();
        assert_eq!(rep.id, mid);
        assert_eq!(rep.msg_type, LPC_REPLY | 0x4300);
        assert_eq!(rep.message_context, 0xABCD);
        assert_eq!(rep.callback_id, info.callback_id as usize);
        assert_eq!(rep.payload, b"async-rep");
    }

    #[test]
    fn callback_association_and_multi_handle_transfer_drain_on_cancel() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        eng.associate_callback(conn, &mut Some((0x7000, 0x8000)))
            .unwrap();
        let (client, cmid, wake) = eng
            .begin_connect(
                conn,
                1,
                2,
                vec![],
                None,
                &mut None,
                0x1111,
                1024,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert_eq!(wake.callback, Some((0x7000, 0x8000)));
        eng.set_pending_message_context(cmid, 0x2222);
        let _ = eng.try_receive(conn).unwrap();
        let (srv, accept_wake) = eng
            .accept_connect(conn, cmid, true, 0x3333, vec![], None, 0, 1024)
            .unwrap();
        let _srv = srv.unwrap();
        assert_eq!(accept_wake.port, Some(client));
        let conn_rep = eng.try_receive(client).unwrap().unwrap();
        assert_eq!(conn_rep.message_context, 0x2222);

        let h1 = HandleTransfer {
            object_body: 0x1001,
            object_type: 1,
            granted_access: 0x3,
        };
        let h2 = HandleTransfer {
            object_body: 0x1002,
            object_type: 2,
            granted_access: 0x5,
        };
        let (info, wake_m) = eng
            .send_message(
                client,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"mh".to_vec(),
                None,
                &mut Some(h1),
                true,
                &mut Some(0x99),
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let mid = info.msg_id;
        eng.set_message_extra_handles(wake_m.port, mid, &mut vec![h2]);
        let (_, cw, drained, _) = eng.cancel_message(client, mid).unwrap();
        assert_eq!(cw.waiter, Some(0x99));
        assert_eq!(drained, vec![h1, h2]);
    }

    #[test]
    fn async_pending_slots_reclaimed_on_cancel_and_disconnect() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        let (client, cmid, _) = eng
            .begin_connect(
                conn,
                1,
                2,
                vec![],
                None,
                &mut Some(1),
                0,
                1024,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let (srv, _) = eng
            .accept_connect(conn, cmid, true, 0, vec![], None, 0, 1024)
            .unwrap();
        let srv = srv.unwrap();
        let _ = eng.take_reply(cmid);
        eng.associate_iocp(client, &mut Some((0x1111, 0x2222)))
            .unwrap();

        // Async request canceled before reply: pending slot must be reclaimed.
        let (m1_info, _) = eng
            .send_message(
                client,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"c".to_vec(),
                None,
                &mut None,
                true,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert_eq!(eng.pending.len(), 1);
        let (outcome, w_cancel, _, _) = eng.cancel_message(client, m1_info.msg_id).unwrap();
        assert_eq!(outcome, CancelOutcome::Canceled);
        assert_eq!(w_cancel, Wake::none());
        // Slot stays tombstoned as `Canceled` so a second cancel reports `RequestCanceled`
        // (matching Windows 10), then is reclaimed when the port closes.
        assert_eq!(eng.pending.len(), 1);
        assert_eq!(eng.pending[0].phase, SlotPhase::Canceled);
        assert_eq!(
            eng.cancel_message(client, m1_info.msg_id),
            Err(AlpcError::RequestCanceled)
        );

        // Async request active when server connection closes: pending slots
        // (including canceled tombstones) must be reclaimed WITHOUT posting a bare IOCP packet.
        let _ = eng
            .send_message(
                client,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"d".to_vec(),
                None,
                &mut None,
                true,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        assert_eq!(eng.pending.len(), 2);
        let wakes = eng.close_port(conn).wakes;
        assert!(eng.pending.is_empty());
        assert!(
            !wakes
                .iter()
                .any(|w| w.port == Some(client) && w.iocp.is_some()),
            "must not post bare IOCP completion packet without a message"
        );
        let _ = eng.remove_port(srv);
        let _ = eng.remove_port(client);
        let _ = eng.remove_port(conn);
    }

    #[test]
    fn typed_metadata_flows_in_band_and_drains_on_remove() {
        #[derive(Default, Debug, PartialEq, Eq)]
        struct PortMeta {
            tag: u32,
        }
        #[derive(Default, Debug, PartialEq, Eq)]
        struct SenderMeta(Option<u64>);

        let mut eng: Engine<PortMeta, SenderMeta, u32> = Engine::new();
        let conn = eng.create_connection_port(0, 256).unwrap();
        eng.port_meta_mut(conn).unwrap().tag = 77;

        let mut conn_sender = SenderMeta(Some(0x1234));
        let mut conn_waiter = Some(901u32);
        let (client, cmid, _) = eng
            .begin_connect(
                conn,
                10,
                11,
                b"hi".to_vec(),
                None,
                &mut conn_waiter,
                0,
                256,
                1, // Identification
                &mut conn_sender,
            )
            .unwrap();
        assert!(conn_waiter.is_none());
        assert_eq!(conn_sender, SenderMeta(None));

        let req = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(req.impersonation_level, 1);
        assert_eq!(req.sender, SenderMeta(Some(0x1234)));

        let (srv, w) = eng
            .accept_connect_any(cmid, true, 0, vec![], None, 0, 256)
            .unwrap();
        assert_eq!(w.waiter, Some(901));
        let _srv = srv.unwrap();
        let _ = eng.take_reply(cmid);

        // Unconsumed inbox message sender drains out on `remove_port`.
        let mut s2 = SenderMeta(Some(0x5678));
        let _ = eng
            .send_message(
                client,
                LPC_DATAGRAM,
                0,
                10,
                11,
                0,
                b"leftover".to_vec(),
                None,
                &mut None,
                false,
                &mut None,
                2,
                &mut s2,
            )
            .unwrap();
        let removed = eng.remove_port(conn);
        assert_eq!(removed.meta, Some(PortMeta { tag: 77 }));
        assert_eq!(removed.dropped_senders, vec![SenderMeta(Some(0x5678))]);
    }

    #[test]
    fn server_comm_disconnect_wakes_pending_client_and_requeue_preserves_order() {
        let mut eng: Engine<(), (), u64> = Engine::new();
        let conn = eng.create_connection_port(0, 256).unwrap();
        let mut cw = Some(101u64);
        let (client, cmid, _) = eng
            .begin_connect(conn, 1, 2, vec![], None, &mut cw, 0, 256, 2, &mut ())
            .unwrap();
        let _ = eng.try_receive(conn).unwrap().unwrap();
        let (srv, _) = eng
            .accept_connect(conn, cmid, true, 0, vec![], None, 0, 256)
            .unwrap();
        let srv = srv.unwrap();
        let _ = eng.take_reply(cmid);

        // Client sends a synchronous request waiting on `srv`.
        let mut req_waiter = Some(202u64);
        let (info, _) = eng
            .send_message(
                client,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"hello".to_vec(),
                None,
                &mut None,
                true,
                &mut req_waiter,
                2,
                &mut (),
            )
            .unwrap();
        let mid = info.msg_id;
        assert!(req_waiter.is_none());

        // Requeue test: dequeue and push back to front preserves order.
        let m = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(m.id, mid);
        assert!(eng.requeue_front(conn, m).is_none());
        let m2 = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(m2.id, mid);
        assert_eq!(m2.payload, b"hello");

        // Closing `ServerComm` wakes the pending client waiter with Disconnected.
        let wakes = eng.close_port(srv).wakes;
        assert!(wakes.iter().any(|w| w.waiter == Some(202)));
        assert!(matches!(
            eng.take_reply(mid),
            Some(ReplyOutcome::Disconnected)
        ));
    }

    #[test]
    fn arrivals_count_each_queued_message_once() {
        let mut eng: Engine<(), (), u64> = Engine::new();
        let conn = eng.create_connection_port(0, 256).unwrap();
        assert_eq!(eng.arrivals(conn), 0);
        let mut cw = Some(1u64);
        let (client, cmid, _) = eng
            .begin_connect(conn, 1, 2, vec![], None, &mut cw, 0, 256, 2, &mut ())
            .unwrap();
        assert_eq!(eng.arrivals(conn), 1);
        // Receiving takes nothing back, and a message put back because the
        // receiver's buffer was too small is the same arrival.
        let request = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(eng.arrivals(conn), 1);
        assert!(eng.requeue_front(conn, request).is_none());
        assert_eq!(eng.arrivals(conn), 1);
        let _ = eng.try_receive(conn).unwrap().unwrap();
        eng.accept_connect(conn, cmid, true, 0, vec![], None, 0, 256)
            .unwrap();
        eng.take_reply(cmid);
        for sent in 1..=3u32 {
            eng.send_message(
                client,
                0,
                0,
                1,
                2,
                0,
                vec![sent as u8],
                None,
                &mut None,
                false,
                &mut None,
                3,
                &mut (),
            )
            .unwrap();
            assert_eq!(eng.arrivals(conn), 1 + sent);
        }
        assert_eq!(eng.arrivals(client), 0);
        assert_eq!(eng.arrivals(PortId(0xdead)), 0);
    }

    #[test]
    fn inbox_len_tracks_queued_messages() {
        let mut eng: Engine<(), (), u64> = Engine::new();
        let conn = eng.create_connection_port(0, 256).unwrap();
        assert_eq!(eng.inbox_len(conn), 0);
        let mut cw = Some(1u64);
        let (client, cmid, _) = eng
            .begin_connect(conn, 1, 2, vec![], None, &mut cw, 0, 256, 2, &mut ())
            .unwrap();
        assert_eq!(eng.inbox_len(conn), 1);
        let _ = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(eng.inbox_len(conn), 0);
        let (srv, _) = eng
            .accept_connect(conn, cmid, true, 0, vec![], None, 0, 256)
            .unwrap();
        assert!(srv.is_some());
        let _ = eng.take_reply(cmid);
        for _ in 0..3 {
            eng.send_message(
                client,
                LPC_DATAGRAM,
                0,
                1,
                2,
                0,
                b"x".to_vec(),
                None,
                &mut None,
                false,
                &mut None,
                2,
                &mut (),
            )
            .unwrap();
        }
        assert_eq!(eng.inbox_len(conn), 3);
        let _ = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(eng.inbox_len(conn), 2);
    }

    #[test]
    fn engine_survives_adversarial_prng_operation_sweep() {
        let mut eng: Engine<u64, u64, u64> = Engine::new();
        let mut rng = 0xA1FC_5EED_1357_2468u64;
        let mut next = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let mut ports: Vec<PortId> = Vec::new();
        let mut msg_ids: Vec<MessageId> = Vec::new();

        for step in 0..8_000usize {
            let op = (next() as usize) % 12;
            let pick_port = |ports: &[PortId], v: u64| -> PortId {
                if !ports.is_empty() && (v & 7) != 0 {
                    ports[(v as usize) % ports.len()]
                } else {
                    PortId(v % 64)
                }
            };
            let pick_msg = |msgs: &[MessageId], v: u64| -> MessageId {
                if !msgs.is_empty() && (v & 7) != 0 {
                    msgs[(v as usize) % msgs.len()]
                } else {
                    MessageId((v as u32) % 128)
                }
            };
            match op {
                0 => {
                    if ports.len() < 24 {
                        let max_len = match (next() as usize) % 4 {
                            0 => 0,
                            1 => 64,
                            2 => 256,
                            _ => 1024,
                        };
                        let q_msgs = 1 + ((next() as usize) % 8);
                        let q_bytes = 64 + ((next() as usize) % 512);
                        if let Ok(p) =
                            eng.create_connection_port_with_limits(0, max_len, q_msgs, q_bytes)
                        {
                            ports.push(p);
                        }
                    }
                }
                1 => {
                    let conn = pick_port(&ports, next());
                    let plen = (next() as usize) % 160;
                    let mut w = Some(step as u64);
                    let mut sender = step as u64;
                    if let Ok((cli, mid, _)) = eng.begin_connect(
                        conn,
                        1,
                        2,
                        vec![0xAB; plen],
                        None,
                        &mut w,
                        0,
                        (next() as usize) % 512,
                        (next() as u32) % 4,
                        &mut sender,
                    ) {
                        ports.push(cli);
                        msg_ids.push(mid);
                    }
                }
                2 => {
                    let conn = pick_port(&ports, next());
                    let mid = pick_msg(&msg_ids, next());
                    let accept = (next() & 1) != 0;
                    let plen = (next() as usize) % 160;
                    if let Ok((Some(srv), _)) = eng.accept_connect(
                        conn,
                        mid,
                        accept,
                        step,
                        vec![0xCD; plen],
                        None,
                        0,
                        (next() as usize) % 512,
                    ) {
                        ports.push(srv);
                    }
                }
                3 => {
                    let p = pick_port(&ports, next());
                    let plen = (next() as usize) % 300;
                    let expects = (next() & 1) != 0;
                    let mut w = expects.then_some(step as u64);
                    let mut sender = step as u64;
                    if let Ok((info, _)) = eng.send_message(
                        p,
                        LPC_REQUEST,
                        0,
                        1,
                        2,
                        step,
                        vec![0xEF; plen],
                        None,
                        &mut None,
                        expects,
                        &mut w,
                        (next() as u32) % 4,
                        &mut sender,
                    ) {
                        msg_ids.push(info.msg_id);
                    }
                }
                4 => {
                    let p = pick_port(&ports, next());
                    let mid = pick_msg(&msg_ids, next());
                    let plen = (next() as usize) % 300;
                    let mut sender = step as u64;
                    eng.send_reply(
                        p,
                        mid,
                        0,
                        1,
                        2,
                        vec![0x55; plen],
                        None,
                        &mut None,
                        (next() as u32) % 4,
                        &mut sender,
                    )
                    .ok();
                }
                5 => {
                    let p = pick_port(&ports, next());
                    if let Ok(Some(m)) = eng.try_receive(p) {
                        msg_ids.push(m.id);
                        if (next() & 3) == 0 {
                            let _ = eng.requeue_front(p, m);
                        }
                    }
                }
                6 => {
                    let p = pick_port(&ports, next());
                    let mid = pick_msg(&msg_ids, next());
                    eng.cancel_message(p, mid).ok();
                }
                7 => {
                    let mid = pick_msg(&msg_ids, next());
                    let _ = eng.abandon_pending(mid);
                }
                8 => {
                    let mid = pick_msg(&msg_ids, next());
                    let _ = eng.take_reply(mid);
                }
                9 => {
                    let p = pick_port(&ports, next());
                    if (next() & 1) == 0 {
                        eng.disconnect_port(p).ok();
                    } else {
                        let _ = eng.close_port(p);
                    }
                }
                10 => {
                    if ports.len() > 4 {
                        let idx = (next() as usize) % ports.len();
                        let p = ports.swap_remove(idx);
                        let _ = eng.remove_port(p);
                    }
                }
                _ => {
                    let p = pick_port(&ports, next());
                    eng.basic_info(p).ok();
                    let _ = eng.has_messages(p);
                    let _ = eng.inbox_len(p);
                    let _ = eng.is_disconnected(p);
                    eng.set_impersonation_level(p, (next() as u32) % 8);
                }
            }
            if msg_ids.len() > 64 {
                msg_ids.drain(..32);
            }
        }
        // Clean teardown of all remaining ports must never panic.
        for p in ports {
            let _ = eng.remove_port(p);
        }
    }

    #[test]
    fn generic_owned_handles_and_targets_drop_outside_engine() {
        use alloc::rc::Rc;
        use core::cell::Cell;

        struct DropToken {
            drops: Rc<Cell<usize>>,
        }
        impl DropToken {
            fn new(drops: &Rc<Cell<usize>>) -> Self {
                Self {
                    drops: Rc::clone(drops),
                }
            }
        }
        impl Clone for DropToken {
            fn clone(&self) -> Self {
                Self {
                    drops: Rc::clone(&self.drops),
                }
            }
        }
        impl Drop for DropToken {
            fn drop(&mut self) {
                self.drops.set(self.drops.get() + 1);
            }
        }

        struct OwnedHandle {
            drops: Rc<Cell<usize>>,
        }
        impl Drop for OwnedHandle {
            fn drop(&mut self) {
                self.drops.set(self.drops.get() + 1);
            }
        }

        type CustomEngine = Engine<(), (), (), OwnedHandle, DropToken, DropToken>;
        let handle_drops = Rc::new(Cell::new(0));
        let target_drops = Rc::new(Cell::new(0));

        let mut eng = CustomEngine::new();
        let conn = eng.create_connection_port(0, 64).unwrap();

        // Associate IOCP and callback. A port keeps its first completion
        // port: a second is refused and left with the caller (not dropped
        // inside `associate_iocp`).
        let mut iocp1 = Some(DropToken::new(&target_drops));
        assert!(eng.associate_iocp(conn, &mut iocp1).is_ok());
        assert!(iocp1.is_none());
        let mut iocp2 = Some(DropToken::new(&target_drops));
        assert_eq!(
            eng.associate_iocp(conn, &mut iocp2).err(),
            Some(AlpcError::AlreadySet)
        );
        assert!(iocp2.is_some());
        assert_eq!(target_drops.get(), 0);
        drop(iocp2);
        assert_eq!(target_drops.get(), 1);

        let mut cb1 = Some(DropToken::new(&target_drops));
        assert!(eng.associate_callback(conn, &mut cb1).unwrap().is_none());

        // Failed association on an invalid port must not consume or drop caller's target.
        let mut unused_iocp = Some(DropToken::new(&target_drops));
        assert_eq!(
            eng.associate_iocp(PortId(9999), &mut unused_iocp).err(),
            Some(AlpcError::InvalidPort)
        );
        assert!(unused_iocp.is_some());
        assert_eq!(target_drops.get(), 1);
        drop(unused_iocp);
        assert_eq!(target_drops.get(), 2);

        // Connect and accept so we can send owned handles.
        let (client, cmsg, w_conn) = eng
            .begin_connect(conn, 1, 1, vec![], None, &mut None, 0, 64, 2, &mut ())
            .unwrap();
        assert!(w_conn.iocp.is_some());
        assert!(w_conn.callback.is_some());
        drop(w_conn);
        // Dropping the cloned wake targets drops 2 clones, leaving the port's originals live.
        assert_eq!(target_drops.get(), 4);

        let (srv_opt, _) = eng
            .accept_connect(conn, cmsg, true, 0, vec![], None, 0, 64)
            .unwrap();
        let srv = srv_opt.unwrap();

        // Failed send (oversized payload) must leave the owned handle unconsumed.
        let mut failed_h = Some(OwnedHandle {
            drops: Rc::clone(&handle_drops),
        });
        assert_eq!(
            eng.send_message(
                client,
                0,
                0,
                1,
                1,
                0,
                vec![0u8; 128],
                None,
                &mut failed_h,
                false,
                &mut None,
                2,
                &mut (),
            )
            .err(),
            Some(AlpcError::MessageTooLong)
        );
        assert!(failed_h.is_some());
        assert_eq!(handle_drops.get(), 0);
        drop(failed_h);
        assert_eq!(handle_drops.get(), 1);

        // Successful send + extra handle, then remove_port drains all owned values
        // without dropping any inside `remove_port`.
        let mut h1 = Some(OwnedHandle {
            drops: Rc::clone(&handle_drops),
        });
        let (info, wake) = eng
            .send_message(
                client,
                0,
                0,
                1,
                1,
                0,
                vec![1, 2, 3],
                None,
                &mut h1,
                false,
                &mut None,
                2,
                &mut (),
            )
            .unwrap();
        assert!(h1.is_none());
        let mut extra = vec![OwnedHandle {
            drops: Rc::clone(&handle_drops),
        }];
        eng.set_message_extra_handles(wake.port, info.msg_id, &mut extra);
        assert!(extra.is_empty());
        drop(wake);
        assert_eq!(handle_drops.get(), 1);
        assert_eq!(target_drops.get(), 6);

        let removed = eng.remove_port(conn);
        // Nothing dropped inside `remove_port`; caller drops outside the lock.
        assert_eq!(removed.dropped_handles.len(), 2);
        assert!(removed.dropped_iocp.is_some());
        assert!(removed.dropped_callback.is_some());
        assert_eq!(handle_drops.get(), 1);
        assert_eq!(target_drops.get(), 6);
        drop(removed);
        assert_eq!(handle_drops.get(), 3);
        assert_eq!(target_drops.get(), 8);

        let _ = eng.remove_port(srv);
        let _ = eng.remove_port(client);
    }

    #[test]
    fn disconnect_port_vs_close_port_and_async_connect_states() {
        let mut eng = TestEngine::new();
        let conn = eng.create_connection_port(0, 256).unwrap();

        // Async connect: pre-accept send fails with LpcRequestsNotAllowed.
        let (cli_pre, cm1, _) = eng
            .begin_connect(conn, 1, 2, vec![], None, &mut None, 0, 256, 2, &mut ())
            .unwrap();
        assert_eq!(
            eng.send_message(
                cli_pre,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"early".to_vec(),
                None,
                &mut None,
                false,
                &mut None,
                2,
                &mut (),
            ),
            Err(AlpcError::LpcRequestsNotAllowed)
        );
        // Async refusal queues nothing and fails both recv and send with ConnectionRefused.
        let _ = eng.try_receive(conn).unwrap().unwrap();
        let (srv_none, w_ref) = eng
            .accept_connect(conn, cm1, false, 0, vec![], None, 0, 256)
            .unwrap();
        assert!(srv_none.is_none());
        assert_eq!(w_ref.port, Some(cli_pre));
        assert_eq!(eng.try_receive(cli_pre), Err(AlpcError::ConnectionRefused));
        assert_eq!(
            eng.send_message(
                cli_pre,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"late".to_vec(),
                None,
                &mut None,
                false,
                &mut None,
                2,
                &mut (),
            ),
            Err(AlpcError::ConnectionRefused)
        );
        let _ = eng.remove_port(cli_pre);

        // `disconnect_port` only marks the port: second call returns Disconnected,
        // receive still waits (`Ok(None)`), and connects fail with Disconnected.
        let (cli_unans, cm2, _) = eng
            .begin_connect(conn, 1, 2, vec![], None, &mut None, 0, 256, 2, &mut ())
            .unwrap();
        assert_eq!(eng.disconnect_port(conn), Ok(()));
        assert_eq!(eng.disconnect_port(conn), Err(AlpcError::Disconnected));
        assert!(
            eng.begin_connect(conn, 1, 2, vec![], None, &mut None, 0, 256, 2, &mut ())
                .is_err()
        );
        // Drain conn inbox; receive on merely disconnected conn waits (Ok(None)).
        let _ = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(eng.try_receive(conn), Ok(None));
        assert!(!eng.should_stay_ready(conn));

        // Closing `conn` delivers LPC_CANCELED to the unanswered async connect
        // and transitions `conn` to PortClosed.
        let wakes = eng.close_port(conn).wakes;
        assert!(wakes.iter().any(|w| w.port == Some(cli_unans)));
        assert_eq!(eng.try_receive(conn), Err(AlpcError::PortClosed));
        let canceled = eng.try_receive(cli_unans).unwrap().unwrap();
        assert_eq!(canceled.msg_type, LPC_CANCELED);
        assert_eq!(canceled.id, cm2);
        let _ = eng.remove_port(cli_unans);
        let _ = eng.remove_port(conn);
    }

    #[test]
    fn ownership_continuation_cancel_and_lpc_kind_semantics() {
        use nk_ntabi::alpc::LPC_CLIENT_DIED;
        let mut eng = TestEngine::new();
        // Legacy LPC port uses 0x000a / 0x0001 (no LPC_CONTINUATION_REQUIRED).
        let lpc_conn = eng
            .create_connection_port_with_kind(0, 256, PortKind::Lpc)
            .unwrap();
        let (lpc_cli, lpc_cmid, _) = eng
            .begin_connect(
                lpc_conn,
                1,
                2,
                vec![],
                None,
                &mut Some(1),
                0,
                256,
                2,
                &mut (),
            )
            .unwrap();
        let creq = eng.try_receive(lpc_conn).unwrap().unwrap();
        assert_eq!(creq.msg_type, LPC_CONNECTION_REQUEST);
        let (lpc_srv, _) = eng
            .accept_connect(lpc_conn, lpc_cmid, true, 0, vec![], None, 0, 256)
            .unwrap();
        let lpc_srv = lpc_srv.unwrap();
        let _ = eng.take_reply(lpc_cmid);
        let (lreq_info, _) = eng
            .send_message(
                lpc_cli,
                0,
                0,
                1,
                2,
                0,
                b"lpc".to_vec(),
                None,
                &mut None,
                true,
                &mut None,
                2,
                &mut (),
            )
            .unwrap();
        let lreq = eng.try_receive(lpc_conn).unwrap().unwrap();
        assert_eq!(lreq.msg_type, LPC_REQUEST);
        // Reusing accepted connect id fails with AccessDenied.
        assert_eq!(
            eng.send_reply(
                lpc_conn,
                lpc_cmid,
                0,
                4,
                8,
                vec![],
                None,
                &mut None,
                2,
                &mut ()
            ),
            Err(AlpcError::AccessDenied)
        );
        eng.send_reply(
            lpc_srv,
            lreq_info.msg_id,
            0,
            4,
            8,
            vec![],
            None,
            &mut None,
            2,
            &mut (),
        )
        .unwrap();
        let _ = eng.remove_port(lpc_cli);
        let _ = eng.remove_port(lpc_srv);
        let _ = eng.remove_port(lpc_conn);

        // ALPC port: ServerComm send without ALLOW_LPC_REQUESTS fails; with it,
        // client's release arrives at server's Connection port with port_context.
        let conn = eng.create_connection_port(0, 256).unwrap();
        let (cli_no, cm_no, _) = eng
            .begin_connect(conn, 10, 11, vec![], None, &mut Some(1), 0, 256, 2, &mut ())
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let (srv_no, _) = eng
            .accept_connect(conn, cm_no, true, 0x11, vec![], None, 0, 256)
            .unwrap();
        let srv_no = srv_no.unwrap();
        let _ = eng.take_reply(cm_no);
        assert_eq!(
            eng.send_message(
                srv_no,
                0,
                0,
                4,
                8,
                0,
                b"nope".to_vec(),
                None,
                &mut None,
                false,
                &mut None,
                2,
                &mut (),
            ),
            Err(AlpcError::LpcRequestsNotAllowed)
        );

        let (cli, cm, _) = eng
            .begin_connect(
                conn,
                20,
                21,
                vec![],
                None,
                &mut Some(2),
                ALPC_PORFLG_ALLOW_LPC_REQUESTS,
                256,
                2,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let (srv, _) = eng
            .accept_connect(conn, cm, true, 0x7777, vec![], None, 0, 256)
            .unwrap();
        let srv = srv.unwrap();
        let _ = eng.take_reply(cm);

        // ServerComm async request -> ClientComm receives -> ClientComm releases -> arrives at conn.
        let (s2c_info, _) = eng
            .send_message(
                srv,
                0,
                0,
                4,
                8,
                0x555,
                b"ask-cli".to_vec(),
                None,
                &mut None,
                true,
                &mut None,
                2,
                &mut (),
            )
            .unwrap();
        assert_eq!(s2c_info.port_context, 0x7777);
        let c_got = eng.try_receive(cli).unwrap().unwrap();
        assert_eq!(c_got.id, s2c_info.msg_id);
        let wake_conn = eng
            .send_reply(
                cli,
                s2c_info.msg_id,
                0,
                20,
                21,
                b"ans-cli".to_vec(),
                None,
                &mut None,
                2,
                &mut (),
            )
            .unwrap();
        assert_eq!(wake_conn.port, Some(conn));
        let conn_got = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(conn_got.msg_type, LPC_REPLY);
        assert_eq!(conn_got.port_context, 0x7777);
        assert_eq!(conn_got.message_context, 0x555);
        assert_eq!(conn_got.payload, b"ans-cli");

        // Continuation (MessageId != 0 without RELEASE_MESSAGE) transfers ownership.
        let (cont_info, _) = eng
            .send_message(
                cli,
                0,
                0,
                20,
                21,
                0,
                b"c0".to_vec(),
                None,
                &mut None,
                true,
                &mut None,
                2,
                &mut (),
            )
            .unwrap();
        let mid = cont_info.msg_id;
        let _ = eng.try_receive(conn).unwrap().unwrap();
        let w_cont = eng
            .continue_message(
                conn,
                mid,
                LPC_REQUEST | LPC_CONTINUATION_REQUIRED,
                0,
                4,
                8,
                b"c1".to_vec(),
                None,
                &mut None,
                &mut None,
                2,
                &mut (),
            )
            .unwrap();
        assert_eq!(w_cont.port, Some(cli));
        // Server no longer owns `mid`: releasing fails with AccessDenied.
        assert_eq!(
            eng.send_reply(conn, mid, 0, 4, 8, vec![], None, &mut None, 2, &mut ()),
            Err(AlpcError::AccessDenied)
        );
        // Client receives continuation (0x2001) and releases it back to conn.
        let cli_cont = eng.try_receive(cli).unwrap().unwrap();
        assert_eq!(cli_cont.id, mid);
        assert_eq!(cli_cont.msg_type, LPC_REQUEST | LPC_CONTINUATION_REQUIRED);
        eng.send_reply(
            cli,
            mid,
            0,
            20,
            21,
            b"done".to_vec(),
            None,
            &mut None,
            2,
            &mut (),
        )
        .unwrap();
        let final_rep = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(final_rep.msg_type, LPC_REPLY);
        assert_eq!(final_rep.payload, b"done");
        // Second reply fails with InvalidMessage.
        assert_eq!(
            eng.send_reply(cli, mid, 0, 20, 21, vec![], None, &mut None, 2, &mut ()),
            Err(AlpcError::InvalidMessage)
        );

        // Held cancel semantics: client gets Retrieved, server gets Pending + queues LPC_CANCELED,
        // Canceling a queued async request succeeds, and a second cancel on
        // the same message returns RequestCanceled (matching Windows 10).
        let (q_info, _) = eng
            .send_message(
                cli,
                0,
                0,
                20,
                21,
                0x77,
                vec![7],
                None,
                &mut None,
                true,
                &mut None,
                2,
                &mut (),
            )
            .unwrap();
        let (qc_res, _, _, _) = eng.cancel_message(cli, q_info.msg_id).unwrap();
        assert_eq!(qc_res, CancelOutcome::Canceled);
        assert_eq!(
            eng.cancel_message(cli, q_info.msg_id),
            Err(AlpcError::RequestCanceled)
        );
        // Drain the canceled notice from conn's inbox before next test.
        let _ = eng.try_receive(conn).unwrap();

        // Canceling an async connection request prevents accept_connect from
        // subsequently accepting it (returns RequestCanceled).
        let (ac_cli, ac_mid, _) = eng
            .begin_connect(conn, 20, 21, vec![], None, &mut None, 0, 64, 2, &mut ())
            .unwrap();
        let _ = eng.try_receive(conn).unwrap().unwrap();
        let (ac_canc, _, _, _) = eng.cancel_message(conn, ac_mid).unwrap();
        assert_eq!(ac_canc, CancelOutcome::Pending);
        assert_eq!(eng.pending_connect_client(conn, ac_mid), None);
        assert_eq!(
            eng.accept_connect(conn, ac_mid, true, 0, vec![], None, 0, 64),
            Err(AlpcError::RequestCanceled)
        );
        let _ = eng.close_port(ac_cli);

        // 2nd server cancel & reply get RequestCanceled, 2nd reply gets InvalidMessage.
        assert_eq!(
            eng.cancel_message(cli, MessageId(0)),
            Err(AlpcError::MessageNotFound)
        );
        assert_eq!(
            eng.cancel_message(cli, MessageId(99999)),
            Err(AlpcError::InvalidMessage)
        );
        let (h_info, _) = eng
            .send_message(
                cli,
                0,
                0,
                20,
                21,
                0x88,
                b"hold".to_vec(),
                None,
                &mut None,
                true,
                &mut None,
                2,
                &mut (),
            )
            .unwrap();
        let hmid = h_info.msg_id;
        let _ = eng.try_receive(conn).unwrap().unwrap();
        let (c_res, _, _, _) = eng.cancel_message(cli, hmid).unwrap();
        assert_eq!(c_res, CancelOutcome::Retrieved);
        let (s_res, s_wake, _, _) = eng.cancel_message(conn, hmid).unwrap();
        assert_eq!(s_res, CancelOutcome::Pending);
        assert_eq!(s_wake.port, Some(cli));
        let cli_canc = eng.try_receive(cli).unwrap().unwrap();
        assert_eq!(cli_canc.msg_type, LPC_CANCELED);
        assert_eq!(cli_canc.id, hmid);
        assert_eq!(cli_canc.callback_id, h_info.callback_id as usize);
        assert!(cli_canc.payload.is_empty());
        assert_eq!(
            eng.cancel_message(conn, hmid),
            Err(AlpcError::RequestCanceled)
        );
        // 1st reply consumes Canceled slot and returns RequestCanceled; 2nd -> InvalidMessage.
        assert_eq!(
            eng.send_reply(conn, hmid, 0, 4, 8, vec![], None, &mut None, 2, &mut ()),
            Err(AlpcError::RequestCanceled)
        );
        assert_eq!(
            eng.send_reply(conn, hmid, 0, 4, 8, vec![], None, &mut None, 2, &mut ()),
            Err(AlpcError::InvalidMessage)
        );

        // Held sync request after client timeout: 1st reply RequestCanceled, 2nd InvalidMessage.
        let (t_info, _) = eng
            .send_message(
                cli,
                0,
                0,
                20,
                21,
                0,
                b"held-to".to_vec(),
                None,
                &mut None,
                true,
                &mut Some(0x999),
                2,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap().unwrap();
        let ab = eng.abandon_pending(t_info.msg_id);
        assert_eq!(ab.waiter, Some(0x999));
        assert_eq!(
            eng.send_reply(
                conn,
                t_info.msg_id,
                0,
                4,
                8,
                vec![],
                None,
                &mut None,
                2,
                &mut ()
            ),
            Err(AlpcError::RequestCanceled)
        );
        assert_eq!(
            eng.send_reply(
                conn,
                t_info.msg_id,
                0,
                4,
                8,
                vec![],
                None,
                &mut None,
                2,
                &mut ()
            ),
            Err(AlpcError::InvalidMessage)
        );

        // Unreceived sync timeout -> converts queued request in place to LPC_CANCELED.
        let (u_info, _) = eng
            .send_message(
                cli,
                0,
                0,
                20,
                21,
                0,
                b"queued-to".to_vec(),
                None,
                &mut None,
                true,
                &mut Some(0xAAA),
                2,
                &mut (),
            )
            .unwrap();
        let ab2 = eng.abandon_pending(u_info.msg_id);
        assert_eq!(ab2.waiter, Some(0xAAA));
        let q_canc = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(q_canc.msg_type, LPC_CANCELED);
        assert_eq!(q_canc.id, u_info.msg_id);
        assert_eq!(q_canc.callback_id, u_info.callback_id as usize);
        assert_eq!((q_canc.client_pid, q_canc.client_tid), (20, 21));
        assert!(q_canc.payload.is_empty());

        // `notify` queues `LPC_CLIENT_DIED` with 8-byte thread creation time.
        let died_time = 0x01DB_AABB_CCDD_EEFFu64 as i64;
        let w_died = eng
            .notify(cli, LPC_CLIENT_DIED, 20, 21, died_time.cast_unsigned())
            .unwrap();
        assert_eq!(w_died.port, Some(conn));
        let died_msg = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(died_msg.msg_type, LPC_CLIENT_DIED);
        assert_eq!((died_msg.client_pid, died_msg.client_tid), (20, 21));
        assert_eq!(died_msg.port_context, 0x7777);
        assert_eq!(died_msg.payload, died_time.to_le_bytes());

        // Held request where client closes AND is removed before server replies:
        // tombstone survives `remove_port(cli)` until server's 1st reply consumes it.
        let (hc_info, _) = eng
            .send_message(
                cli,
                0,
                0,
                20,
                21,
                0,
                b"held-close".to_vec(),
                None,
                &mut None,
                true,
                &mut None,
                2,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap().unwrap();
        let _ = eng.remove_port(cli);
        assert_eq!(
            eng.send_reply(
                conn,
                hc_info.msg_id,
                0,
                4,
                8,
                vec![],
                None,
                &mut None,
                2,
                &mut (),
            ),
            Err(AlpcError::RequestCanceled)
        );
        assert_eq!(
            eng.send_reply(
                conn,
                hc_info.msg_id,
                0,
                4,
                8,
                vec![],
                None,
                &mut None,
                2,
                &mut (),
            ),
            Err(AlpcError::InvalidMessage)
        );

        let _ = eng.remove_port(cli_no);
        let _ = eng.remove_port(srv_no);
        let _ = eng.remove_port(srv);
        let _ = eng.remove_port(conn);

        // `allows_impersonation`: ALPC `Connection` checks its own flag,
        // `ServerComm` checks the paired `ClientComm`'s consent flag, and
        // legacy LPC allows impersonation on both.
        let alpc_no_imp = eng.create_connection_port(0, 256).unwrap();
        let alpc_imp = eng
            .create_connection_port(ALPC_PORFLG_ALLOW_IMPERSONATION, 256)
            .unwrap();
        let lpc_imp = eng
            .create_connection_port_with_kind(0, 256, PortKind::Lpc)
            .unwrap();
        assert!(!eng.allows_impersonation(alpc_no_imp));
        assert!(eng.allows_impersonation(alpc_imp));
        assert!(eng.allows_impersonation(lpc_imp));
        let (cli_imp, cmid, _) = eng
            .begin_connect(
                alpc_no_imp,
                4,
                8,
                vec![],
                None,
                &mut None,
                ALPC_PORFLG_ALLOW_IMPERSONATION,
                256,
                2,
                &mut (),
            )
            .unwrap();
        let _ = eng.try_receive(alpc_no_imp).unwrap().unwrap();
        let (srv_comm_imp, _) = eng
            .accept_connect(alpc_no_imp, cmid, true, 0, vec![], None, 0, 256)
            .unwrap();
        let srv_comm_imp = srv_comm_imp.unwrap();
        assert!(!eng.allows_impersonation(alpc_no_imp));
        assert!(eng.allows_impersonation(srv_comm_imp));
        assert!(!eng.allows_impersonation(cli_imp));
        let _ = eng.remove_port(srv_comm_imp);
        let _ = eng.remove_port(cli_imp);
        let _ = eng.remove_port(alpc_no_imp);
        let _ = eng.remove_port(alpc_imp);
        let _ = eng.remove_port(lpc_imp);

        // `basic_info` reports `0x20000` on `Connection`, `server_session_info`
        // resolves the server's `(session_id, pid)` across all 3 roles, and
        // `set_port_attributes` updates `max_message_len` without enabling
        // `ALPC_PORFLG_ALLOW_IMPERSONATION`.
        let c = eng.create_connection_port(0, 256).unwrap();
        eng.set_server_session(c, 3, 4242);
        assert_eq!(eng.basic_info(c).unwrap().0, ALPC_PORFLG_ALLOW_LPC_REQUESTS);
        assert_eq!(eng.server_session_info(c), Ok((3, 4242)));
        let (cl, mid, _) = eng
            .begin_connect(c, 10, 20, vec![], None, &mut None, 0x100, 256, 2, &mut ())
            .unwrap();
        assert_eq!(eng.basic_info(cl).unwrap().0, 0x100);
        assert_eq!(eng.server_session_info(cl), Ok((3, 4242)));
        let _ = eng.try_receive(c).unwrap().unwrap();
        let (sc, _) = eng
            .accept_connect(c, mid, true, 0x5555, vec![], None, 0, 256)
            .unwrap();
        let sc = sc.unwrap();
        assert_eq!(eng.basic_info(sc).unwrap().0, 0);
        assert_eq!(eng.server_session_info(sc), Ok((3, 4242)));
        eng.set_port_attributes(c, 1024, 1).unwrap();
        assert_eq!(eng.basic_info(c).unwrap().3, 1024);
        assert!(!eng.allows_impersonation(c));
        let _ = eng.remove_port(sc);
        let _ = eng.remove_port(cl);
        let _ = eng.remove_port(c);
    }

    #[test]
    fn sync_continuation_and_receiver_sync_cancel_resolve_waiters() {
        let mut eng: Engine<u64, u64, u64, u64, u64> = Engine::new();
        let conn = eng.create_connection_port(0, 512).unwrap();
        let mut connect_waiter = Some(10u64);
        let mut sender = 1u64;
        let (cli, cmid, _) = eng
            .begin_connect(
                conn,
                1,
                1,
                vec![],
                None,
                &mut connect_waiter,
                0,
                512,
                2,
                &mut sender,
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap().unwrap();
        let (srv, _) = eng
            .accept_connect(conn, cmid, true, 0x10, vec![], None, 0, 512)
            .unwrap();
        let srv = srv.unwrap();
        let _ = eng.take_reply(cmid);

        // 1. Sync client request -> server receives and sends continuation (`continue_message`)
        //    which resolves the blocked sync waiter directly.
        assert!(eng.port_meta(conn).is_some());
        assert_eq!(eng.ports_meta().count(), 3);
        let mut iocp = Some(77u64);
        eng.associate_iocp(conn, &mut iocp).unwrap();
        assert_eq!(eng.port_iocp(conn), Some(&77));
        let mut cb = Some((88usize, 99usize));
        let _ = eng.associate_callback(conn, &mut cb).unwrap();
        assert_eq!(eng.port_callback(conn), Some(&(88, 99)));
        let mut w1 = Some(101u64);
        let mut s1 = 11u64;
        let (info1, _) = eng
            .send_message(
                cli,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                vec![1, 2, 3],
                None,
                &mut None,
                true,
                &mut w1,
                2,
                &mut s1,
            )
            .unwrap();
        assert_ne!(eng.pending_callback_id(info1.msg_id), 0);
        assert_eq!(eng.pending_callback_id(MessageId(99999)), 0);
        eng.set_message_impersonation(conn, info1.msg_id, 3);
        assert_eq!(eng.peek_inbox_front(conn).unwrap().impersonation_level, 3);
        let req1 = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(req1.id, info1.msg_id);
        let mut s_cont = 12u64;
        let wake = eng
            .continue_message(
                srv,
                info1.msg_id,
                LPC_REQUEST,
                0,
                9,
                10,
                vec![4, 5],
                None,
                &mut None,
                &mut None,
                2,
                &mut s_cont,
            )
            .unwrap();
        assert_eq!(wake.waiter, Some(101));
        assert!(matches!(
            eng.take_reply(info1.msg_id),
            Some(ReplyOutcome::Replied(m)) if m.payload == [4, 5]
        ));

        // 2. Sync client request -> server receives and cancels it -> sync waiter woken with Canceled.
        let mut w2 = Some(202u64);
        let mut s2 = 21u64;
        let (info2, _) = eng
            .send_message(
                cli,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                vec![9],
                None,
                &mut None,
                true,
                &mut w2,
                2,
                &mut s2,
            )
            .unwrap();
        let _ = eng.try_receive(conn).unwrap().unwrap();
        let (outcome, wake2, _, _) = eng.cancel_message(srv, info2.msg_id).unwrap();
        assert_eq!(outcome, CancelOutcome::Pending);
        assert_eq!(wake2.waiter, Some(202));
        assert!(matches!(
            eng.take_reply(info2.msg_id),
            Some(ReplyOutcome::Canceled)
        ));

        let _ = eng.remove_port(srv);
        let _ = eng.remove_port(cli);
        let _ = eng.remove_port(conn);
    }
}
