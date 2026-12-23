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

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use nk_ntabi::alpc::{
    LPC_CANCELED, LPC_CONNECTION_REPLY, LPC_CONNECTION_REQUEST, LPC_CONTINUATION_REQUIRED,
    LPC_DATAGRAM, LPC_KERNELMODE_MESSAGE, LPC_PORT_CLOSED, LPC_REPLY, LPC_REQUEST,
};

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
    flags: u32,
    max_message_len: usize,
    max_inbox_messages: usize,
    max_inbox_bytes: usize,
    queued_bytes: usize,
    impersonation_level: u32,
    sequence_no: u32,
    disconnected: bool,
    /// True once the port's last handle has closed (`close_port` / `remove_port`).
    closed: bool,
    /// Incoming messages queued for receivers on this port.
    inbox: VecDeque<Message<S, H>>,
    /// Associated IOCP target (e.g. `(ObRef<IoCompletion>, completion_key)`).
    iocp: Option<I>,
    /// Associated kernel callback target (e.g. `(ObRef<Callback>, context)`).
    callback: Option<C>,
    /// Caller-owned per-port metadata (e.g. port body, sections, security contexts).
    meta: P,
}

/// A pending synchronous request or connection awaiting a reply.
struct PendingSlot<S, W, H> {
    id: MessageId,
    /// Port waiting for this reply (`ClientComm` for connect/client requests,
    /// `ServerComm` or `Connection` for server-to-client requests).
    waiter_port: PortId,
    /// Target port expected to answer (`Connection` or `ClientComm`).
    responder_port: PortId,
    /// Whether this is a connection request (`NtAlpcConnectPort`).
    is_connect: bool,
    /// Whether this slot has a synchronous waiter (even after `waiter` is taken
    /// on resolution, `is_sync` stays true so `take_reply` owns cleanup).
    is_sync: bool,
    /// Synchronous waiter handle moved into [`Wake::waiter`] upon resolution,
    /// or `None` for an asynchronous ALPC request whose reply is delivered to
    /// `waiter_port`'s inbox / associated IOCP.
    waiter: Option<W>,
    /// Client's `ALPC_CONTEXT_ATTR.MessageContext` to echo on async replies.
    message_context: usize,
    /// Client's `PORT_MESSAGE.ClientViewSizeOrCallbackId` to echo on async replies.
    callback_id: usize,
    /// Completed outcome once resolved (`None` while still pending).
    outcome: Option<ReplyOutcome<S, H>>,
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

    /// Mutably iterate over all live `(PortId, &mut P)` pairs.
    pub fn ports_meta_mut(&mut self) -> impl Iterator<Item = (PortId, &mut P)> {
        self.ports.iter_mut().map(|p| (p.id, &mut p.meta))
    }

    /// Create a listening connection port (`NtAlpcCreatePort`).
    pub fn create_connection_port(
        &mut self,
        flags: u32,
        max_message_len: usize,
    ) -> Result<PortId, AlpcError> {
        self.create_connection_port_with_limits(
            flags,
            max_message_len,
            DEFAULT_MAX_INBOX_MESSAGES,
            DEFAULT_MAX_INBOX_BYTES,
        )
    }

    /// Create a listening connection port with explicit inbox limits.
    pub fn create_connection_port_with_limits(
        &mut self,
        flags: u32,
        max_message_len: usize,
        max_inbox_messages: usize,
        max_inbox_bytes: usize,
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
            flags,
            max_message_len: eff_max,
            max_inbox_messages: max_inbox_messages.max(1),
            max_inbox_bytes: max_inbox_bytes.max(eff_max),
            queued_bytes: 0,
            impersonation_level: SECURITY_IMPERSONATION,
            sequence_no: 0,
            disconnected: false,
            closed: false,
            inbox: VecDeque::new(),
            iocp: None,
            callback: None,
            meta: P::default(),
        });
        Ok(id)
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
    pub fn basic_info(&self, port_id: PortId) -> Result<(u32, u32, usize, usize), AlpcError> {
        let p = self.port(port_id).ok_or(AlpcError::InvalidPort)?;
        let ctx = match p.role {
            PortRole::ServerComm { port_context, .. } => port_context,
            _ => 0,
        };
        Ok((p.flags, p.sequence_no, ctx, p.max_message_len))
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
        let conn_max = {
            let c = self.port(conn_port).ok_or(AlpcError::InvalidPort)?;
            if c.disconnected || !matches!(c.role, PortRole::Connection) {
                return Err(AlpcError::Disconnected);
            }
            if c.inbox.len() >= c.max_inbox_messages
                || c.queued_bytes.saturating_add(payload.len()) > c.max_inbox_bytes
            {
                return Err(AlpcError::QuotaExceeded);
            }
            c.max_message_len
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
        let clamped_imp = impersonation_level.min(3);
        let taken_waiter = waiter.take();
        let taken_sender = core::mem::take(sender);

        self.ports.push(PortState {
            id: client_id,
            role: PortRole::ClientComm {
                conn: conn_port,
                state: ClientState::Connecting,
            },
            flags,
            max_message_len: eff_max,
            max_inbox_messages: DEFAULT_MAX_INBOX_MESSAGES,
            max_inbox_bytes: DEFAULT_MAX_INBOX_BYTES.max(eff_max),
            queued_bytes: 0,
            impersonation_level: clamped_imp,
            sequence_no: 0,
            disconnected: false,
            closed: false,
            inbox: VecDeque::new(),
            iocp: None,
            callback: None,
            meta: P::default(),
        });

        let is_sync = taken_waiter.is_some();
        self.pending.push(PendingSlot {
            id: msg_id,
            waiter_port: client_id,
            responder_port: conn_port,
            is_connect: true,
            is_sync,
            waiter: taken_waiter,
            message_context: 0,
            callback_id: 0,
            outcome: None,
        });

        let c = self.port_mut(conn_port).ok_or(AlpcError::InvalidPort)?;
        let conn_iocp = c.iocp.clone();
        let conn_cb = c.callback.clone();
        c.sequence_no = c.sequence_no.wrapping_add(1);
        let seq = c.sequence_no;
        c.queued_bytes = c.queued_bytes.saturating_add(payload.len());
        c.inbox.push_back(Message {
            id: msg_id,
            msg_type: LPC_CONNECTION_REQUEST,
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
                s.id == msg_id
                    && s.is_connect
                    && s.responder_port == conn_port
                    && s.outcome.is_none()
            })
            .ok_or(AlpcError::ReplyMismatch)?;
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
        let conn_port = self.pending[slot_idx].responder_port;
        let msg_id = self.pending[slot_idx].id;
        let client_port = self.pending[slot_idx].waiter_port;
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

        let conn_max = self
            .port(conn_port)
            .map(|c| c.max_message_len)
            .unwrap_or(65536);
        let eff_max = if max_message_len == 0 {
            conn_max
        } else {
            max_message_len.min(conn_max)
        };
        let server_comm = self.alloc_port_id();
        self.ports.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
        if !is_sync
            && let Some(cp) = self.port_mut(client_port)
            && !cp.disconnected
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
            flags,
            max_message_len: eff_max,
            max_inbox_messages: DEFAULT_MAX_INBOX_MESSAGES,
            max_inbox_bytes: DEFAULT_MAX_INBOX_BYTES.max(eff_max),
            queued_bytes: 0,
            impersonation_level: SECURITY_IMPERSONATION,
            sequence_no: 0,
            disconnected: false,
            closed: false,
            inbox: VecDeque::new(),
            iocp: None,
            callback: None,
            meta: P::default(),
        });

        if let Some(cp) = self.port_mut(client_port) {
            cp.role = PortRole::ClientComm {
                conn: conn_port,
                state: ClientState::Connected(server_comm),
            };
        }

        if !is_sync {
            // Asynchronous connection acceptance: deliver `LPC_CONNECTION_REPLY`
            // into `client_port`'s inbox and wake its wait event / IOCP / callback.
            self.pending.swap_remove(slot_idx);
            let mut wake = Wake::none();
            if let Some(cp) = self.port_mut(client_port)
                && !cp.disconnected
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
    /// On Windows:
    /// - A refused async connection fails with `STATUS_PORT_CONNECTION_REFUSED`.
    /// - A port whose last handle has closed fails with `STATUS_PORT_CLOSED`
    ///   once its inbox drains.
    /// - A port merely marked disconnected by `NtAlpcDisconnectPort` waits
    ///   like any other plain port (`Ok(None)`).
    pub fn try_receive(&mut self, port_id: PortId) -> Result<Option<Message<S, H>>, AlpcError> {
        let p = self.port_mut(port_id).ok_or(AlpcError::InvalidPort)?;
        if let Some(msg) = p.inbox.pop_front() {
            p.queued_bytes = p.queued_bytes.saturating_sub(msg.payload.len());
            return Ok(Some(msg));
        }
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
        Ok(None)
    }

    /// Send a reply to an existing pending request (`msg_id`).
    ///
    /// `handle` and `sender` are only consumed on `Ok`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_reply(
        &mut self,
        sender_port: PortId,
        msg_id: MessageId,
        client_pid: usize,
        client_tid: usize,
        payload: Vec<u8>,
        view: Option<ViewTransfer>,
        handle: &mut Option<H>,
        max_impersonation: u32,
        sender: &mut S,
    ) -> Result<Wake<W, I, C>, AlpcError> {
        let port = self.port(sender_port).ok_or(AlpcError::InvalidPort)?;
        let eff_imp = port.impersonation_level.min(max_impersonation.min(3));
        let conn_of_sender = match port.role {
            PortRole::ServerComm { conn, .. } => Some(conn),
            _ => None,
        };
        let slot_idx = self
            .pending
            .iter()
            .position(|s| {
                s.id == msg_id
                    && !s.is_connect
                    && s.outcome.is_none()
                    && (s.responder_port == sender_port
                        || conn_of_sender.is_some_and(|c| c == s.responder_port))
            })
            .ok_or(AlpcError::ReplyMismatch)?;

        if !self.pending[slot_idx].is_sync {
            // Asynchronous ALPC request: deliver `LPC_REPLY` directly into
            // `waiter_port`'s inbox (or its parent `Connection` port's inbox
            // when `waiter_port` is a `ServerComm` port) and wake its event /
            // associated IOCP.
            let waiter_port = self.pending[slot_idx].waiter_port;
            let (deliver_port, deliver_port_ctx) = {
                let w = self.port(waiter_port).ok_or(AlpcError::Disconnected)?;
                if w.disconnected {
                    return Err(AlpcError::Disconnected);
                }
                match w.role {
                    PortRole::ServerComm {
                        conn, port_context, ..
                    } if w.iocp.is_none() && w.callback.is_none() => (conn, port_context),
                    _ => (waiter_port, 0),
                }
            };
            {
                let d = self.port_mut(deliver_port).ok_or(AlpcError::Disconnected)?;
                if d.disconnected {
                    return Err(AlpcError::Disconnected);
                }
                d.inbox.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
            }
            let slot = self.pending.swap_remove(slot_idx);
            let taken_handle = handle.take();
            let taken_sender = core::mem::take(sender);
            let d = self.port_mut(deliver_port).ok_or(AlpcError::Disconnected)?;
            let dest_iocp = d.iocp.clone();
            let dest_cb = d.callback.clone();
            d.sequence_no = d.sequence_no.wrapping_add(1);
            let seq = d.sequence_no;
            d.queued_bytes = d.queued_bytes.saturating_add(payload.len());
            d.inbox.push_back(Message {
                id: msg_id,
                msg_type: LPC_REPLY,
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
        let w = self.pending[slot_idx].waiter.take();
        self.pending[slot_idx].outcome = Some(ReplyOutcome::Replied(Message {
            id: msg_id,
            msg_type: LPC_REPLY,
            data_info_offset: 0,
            client_pid,
            client_tid,
            callback_id: 0,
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

    /// Check whether `msg_id` currently matches an unanswered non-connect
    /// pending request answerable by `sender_port`.
    pub fn is_pending_reply(&self, sender_port: PortId, msg_id: MessageId) -> bool {
        let Some(sender) = self.port(sender_port) else {
            return false;
        };
        let conn_of_sender = match sender.role {
            PortRole::ServerComm { conn, .. } => Some(conn),
            _ => None,
        };
        self.pending.iter().any(|s| {
            s.id == msg_id
                && !s.is_connect
                && s.outcome.is_none()
                && (s.responder_port == sender_port
                    || conn_of_sender.is_some_and(|c| c == s.responder_port))
        })
    }

    /// Whether `port_id` (or its parent `Connection` port for a `ServerComm`)
    /// currently has an associated I/O completion port.
    pub fn port_has_iocp(&self, port_id: PortId) -> bool {
        let Some(p) = self.port(port_id) else {
            return false;
        };
        if p.iocp.is_some() {
            return true;
        }
        match p.role {
            PortRole::ServerComm { conn, .. } => self.port(conn).is_some_and(|c| c.iocp.is_some()),
            _ => false,
        }
    }

    /// Update the `message_context` recorded on a pending request/connect slot.
    pub fn set_pending_message_context(&mut self, msg_id: MessageId, message_context: usize) {
        if let Some(slot) = self.pending.iter_mut().find(|s| s.id == msg_id) {
            slot.message_context = message_context;
        }
    }

    /// Update the `callback_id` recorded on a pending request slot.
    pub fn set_pending_callback_id(&mut self, msg_id: MessageId, callback_id: usize) {
        if let Some(slot) = self.pending.iter_mut().find(|s| s.id == msg_id) {
            slot.callback_id = callback_id;
        }
    }

    /// Send a new request or datagram from `sender_port`: a client's port
    /// sends to the connection port it is connected to, a server's
    /// communication port to its client, and a connection port to itself.
    /// The last is what Windows 10 does for a port made by
    /// `NtAlpcCreatePort`, with clients or without, from user mode and
    /// from kernel mode: the owner finds the message in its own queue
    /// (CoreMessaging wakes its receive loop so, and `win32kfull` asks
    /// `csrss.exe` for threads through `CsrApiPort`).
    ///
    /// When `expects_reply` is true, registers a pending reply slot with
    /// `waiter` and returns its assigned [`MessageId`]. `handle`, `waiter`, and
    /// `sender` are only consumed on `Ok`.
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
    ) -> Result<(MessageId, Wake<W, I, C>), AlpcError> {
        let (dest_port, port_context, max_len, sender_imp) = {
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
                    (conn, ctx, p.max_message_len, p.impersonation_level)
                }
                PortRole::ClientComm { .. } => unreachable!(),
                PortRole::ServerComm { peer, .. } => {
                    (peer, 0, p.max_message_len, p.impersonation_level)
                }
                PortRole::Connection => (sender_port, 0, p.max_message_len, p.impersonation_level),
            }
        };

        if payload.len() > max_len {
            return Err(AlpcError::MessageTooLong);
        }

        {
            let d = self.port(dest_port).ok_or(AlpcError::Disconnected)?;
            if d.disconnected {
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
        let eff_type = if (msg_type & 0xFF) != 0 {
            msg_type
        } else if expects_reply {
            LPC_REQUEST | (msg_type & 0xFF00)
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
                waiter_port: sender_port,
                responder_port: dest_port,
                is_connect: false,
                is_sync,
                waiter: taken_waiter,
                message_context,
                callback_id: 0,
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
            callback_id: 0,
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
            msg_id,
            Wake {
                port: Some(dest_port),
                iocp: dest_iocp,
                callback: dest_cb,
                waiter: None,
            },
        ))
    }

    /// Take the resolved outcome of a pending wait (`msg_id`), removing the
    /// slot if resolved. Returns `None` if still pending.
    pub fn take_reply(&mut self, msg_id: MessageId) -> Option<ReplyOutcome<S, H>> {
        let idx = self.pending.iter().position(|s| s.id == msg_id)?;
        self.pending[idx].outcome.as_ref()?;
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

    /// Remove a pending slot on caller timeout (so late replies don't leak),
    /// returning both any resolved outcome and any unconsumed waiter handle so
    /// the caller can drop them outside the engine lock.
    pub fn abandon_pending(
        &mut self,
        msg_id: MessageId,
    ) -> (Option<ReplyOutcome<S, H>>, Option<W>) {
        let Some(idx) = self.pending.iter().position(|s| s.id == msg_id) else {
            return (None, None);
        };
        let slot = self.pending.swap_remove(idx);
        (slot.outcome, slot.waiter)
    }

    /// Cancel an in-flight message (`NtAlpcCancelMessage`). Enforces that
    /// `caller_port` is authorized to cancel `msg_id` (the sender, receiver,
    /// or a port in the same server group as the receiver). Removes it from
    /// its inbox if not yet dequeued, wakes any waiting sender with `Canceled`,
    /// and returns any unconsumed transferred handles and sender payloads so
    /// the caller can release them outside the engine lock.
    #[allow(clippy::type_complexity)]
    pub fn cancel_message(
        &mut self,
        caller_port: PortId,
        msg_id: MessageId,
    ) -> Result<(Wake<W, I, C>, Vec<H>, Vec<S>), AlpcError> {
        if self.port(caller_port).is_none() {
            return Err(AlpcError::InvalidPort);
        }
        let mut inbox_loc: Option<(usize, usize)> = None;
        for (p_idx, p) in self.ports.iter().enumerate() {
            if let Some(m_pos) = p.inbox.iter().position(|m| m.id == msg_id) {
                let m = &p.inbox[m_pos];
                let allowed = m.source_port == caller_port
                    || p.id == caller_port
                    || self.same_server_group(caller_port, p.id);
                if !allowed {
                    return Err(AlpcError::NotFound);
                }
                inbox_loc = Some((p_idx, m_pos));
                break;
            }
        }
        let pending_idx = self
            .pending
            .iter()
            .position(|s| s.id == msg_id && s.outcome.is_none());
        if let Some(s_idx) = pending_idx {
            let s = &self.pending[s_idx];
            let allowed = s.waiter_port == caller_port
                || s.responder_port == caller_port
                || self.same_server_group(caller_port, s.responder_port);
            if !allowed {
                return Err(AlpcError::NotFound);
            }
        }
        let mut dropped_handles = Vec::new();
        let mut dropped_senders = Vec::new();
        if let Some((p_idx, m_pos)) = inbox_loc {
            let extra_len = self.ports[p_idx].inbox[m_pos].extra_handles.len();
            dropped_handles
                .try_reserve(1 + extra_len)
                .map_err(|_| AlpcError::NoMemory)?;
            dropped_senders
                .try_reserve(1)
                .map_err(|_| AlpcError::NoMemory)?;
            if let Some(removed) = self.ports[p_idx].inbox.remove(m_pos) {
                self.ports[p_idx].queued_bytes = self.ports[p_idx]
                    .queued_bytes
                    .saturating_sub(removed.payload.len());
                if let Some(ht) = removed.handle {
                    dropped_handles.push(ht);
                }
                dropped_handles.extend(removed.extra_handles);
                dropped_senders.push(removed.sender);
            }
        }
        if let Some(s_idx) = pending_idx {
            if !self.pending[s_idx].is_sync {
                // Async pending request/connect: no synchronous waiter will
                // call `take_reply`, so remove the slot now to prevent leaking.
                self.pending.swap_remove(s_idx);
                return Ok((Wake::none(), dropped_handles, dropped_senders));
            }
            let slot = &mut self.pending[s_idx];
            slot.outcome = Some(ReplyOutcome::Canceled);
            let w = slot.waiter.take();
            return Ok((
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
        Ok((Wake::none(), dropped_handles, dropped_senders))
    }

    /// Disconnect a port (`NtAlpcDisconnectPort` or handle teardown).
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
    /// return `STATUS_PORT_CLOSED`, fails pending synchronous waiters whose
    /// responder is this port, converts unanswered async connects to
    /// `LPC_CANCELED`, and notifies the server's connection port with
    /// `LPC_PORT_CLOSED` when a `ClientComm` closes while its `ServerComm` is
    /// still open. Never posts a bare IOCP completion packet without queuing a
    /// message.
    pub fn close_port(&mut self, port_id: PortId) -> Vec<Wake<W, I, C>> {
        let mut wakes = Vec::new();
        let role = {
            let Some(p) = self.port_mut(port_id) else {
                return wakes;
            };
            if p.closed {
                return wakes;
            }
            p.closed = true;
            p.disconnected = true;
            p.role
        };

        // Pre-reserve teardown wakes best-effort so port teardown never aborts
        // on pool exhaustion.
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

        // Fail sync waiters whose responder or waiter is `port_id`; remove
        // async slots (recording unanswered async connects on a closing
        // `Connection` port so their clients receive `LPC_CANCELED`).
        let mut unanswered_async_connects: Vec<(PortId, MessageId, usize, usize)> = Vec::new();
        let mut i = 0;
        while i < self.pending.len() {
            if self.pending[i].outcome.is_none()
                && (self.pending[i].responder_port == port_id
                    || self.pending[i].waiter_port == port_id)
            {
                if !self.pending[i].is_sync {
                    let slot = self.pending.swap_remove(i);
                    if slot.is_connect
                        && slot.responder_port == port_id
                        && unanswered_async_connects.try_reserve(1).is_ok()
                    {
                        unanswered_async_connects.push((
                            slot.waiter_port,
                            slot.id,
                            slot.message_context,
                            slot.callback_id,
                        ));
                    }
                    continue;
                }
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
                        c.sequence_no = c.sequence_no.wrapping_add(1);
                        let seq = c.sequence_no;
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
                            payload: Vec::new(),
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
                if let Some(cp) = self.port_mut(peer) {
                    cp.disconnected = true;
                }
                // Wake/fail any client threads waiting on pending synchronous
                // requests sent through this server comm port; remove async
                // slots without posting bare IOCP packets.
                let mut i = 0;
                while i < self.pending.len() {
                    if self.pending[i].outcome.is_none()
                        && (self.pending[i].waiter_port == peer
                            || self.pending[i].responder_port == port_id)
                    {
                        if !self.pending[i].is_sync {
                            self.pending.swap_remove(i);
                            continue;
                        }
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
                        && child_peers.contains(&self.pending[i].waiter_port)
                    {
                        if !self.pending[i].is_sync {
                            self.pending.swap_remove(i);
                            continue;
                        }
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
        wakes
    }

    /// Push a previously dequeued message back onto the front of `port_id`'s
    /// inbox (e.g. when `write_port_message` returned `STATUS_BUFFER_TOO_SMALL`
    /// so the caller can retry with a larger buffer without losing the message).
    /// Returns `None` on success, or `Some(msg)` if `port_id` no
    /// longer exists or queue reservation fails.
    pub fn requeue_front(&mut self, port_id: PortId, msg: Message<S, H>) -> Option<Message<S, H>> {
        let Some(p) = self.port_mut(port_id) else {
            return Some(msg);
        };
        if p.inbox.try_reserve(1).is_err() {
            return Some(msg);
        }
        p.queued_bytes = p.queued_bytes.saturating_add(msg.payload.len());
        p.inbox.push_front(msg);
        None
    }

    /// Permanently remove `port_id` from the engine (on object delete),
    /// returning the port's metadata `P`, wake notifications, IOCP/callback
    /// targets, and any unconsumed handles, senders, or waiters so the kernel
    /// can release all object references outside the engine lock.
    pub fn remove_port(&mut self, port_id: PortId) -> RemovedPort<P, S, W, H, I, C> {
        let wakes = self.close_port(port_id);
        let mut dropped_handles = Vec::new();
        let mut dropped_senders = Vec::new();
        let mut dropped_waiters = Vec::new();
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
        // Drain any orphaned resolved pending replies targeting `port_id`.
        let mut i = 0;
        while i < self.pending.len() {
            if self.pending[i].waiter_port == port_id
                && (self.pending[i].outcome.is_some() || !self.pending[i].is_sync)
            {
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
/// which wrote `written` there: a request when the send `expects_reply`,
/// a datagram otherwise, with the bits that are the sender's to set.
///
/// The kinds other than these two are the kernel's to send (a port
/// closed, a client died, a connection request), and
/// `LPC_KERNELMODE_MESSAGE` says a driver sent the message; servers act
/// on both without looking further, so neither is taken from the sender.
/// Windows sets `LPC_CONTINUATION_REQUIRED` on a request itself; here a
/// request has it when its sender wrote it.
pub const fn user_message_type(written: u16, expects_reply: bool) -> u16 {
    let senders = written & SENDER_TYPE_BITS;
    if expects_reply {
        LPC_REQUEST | senders | (written & LPC_CONTINUATION_REQUIRED)
    } else {
        LPC_DATAGRAM | senders
    }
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
        assert_eq!(first.msg_type, LPC_CONNECTION_REQUEST);
        let second = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(second.id, from_driver);
        assert_eq!(
            second.msg_type,
            LPC_CONNECTION_REQUEST | LPC_KERNELMODE_MESSAGE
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
        let (mid, _) = eng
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
        assert_eq!(rx.id, mid);
        assert_eq!(rx.msg_type, LPC_DATAGRAM | LPC_KERNELMODE_MESSAGE);
    }

    #[test]
    fn a_user_mode_sender_does_not_type_its_message() {
        use nk_ntabi::alpc::{LPC_CLIENT_DIED, LPC_KERNELMODE_MESSAGE, LPC_NO_IMPERSONATE};
        // Whatever kind the sender wrote, the receiver is handed a
        // request or a datagram, as the send was.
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
            assert_eq!(user_message_type(written, true), LPC_REQUEST);
            assert_eq!(user_message_type(written, false), LPC_DATAGRAM);
        }
        // A message is not marked a driver's by its sender.
        for written in [
            LPC_KERNELMODE_MESSAGE,
            LPC_KERNELMODE_MESSAGE | LPC_REQUEST,
            LPC_KERNELMODE_MESSAGE | LPC_PORT_CLOSED,
            0x1000,
        ] {
            assert_eq!(user_message_type(written, true), LPC_REQUEST);
            assert_eq!(user_message_type(written, false), LPC_DATAGRAM);
        }
        // The bits Windows hands on from the sender are handed on.
        assert_eq!(
            user_message_type(LPC_NO_IMPERSONATE, false),
            LPC_NO_IMPERSONATE | LPC_DATAGRAM
        );
        assert_eq!(user_message_type(0x0100, true), 0x0100 | LPC_REQUEST);
        assert_eq!(user_message_type(0xFFFF, false), 0x4F00 | LPC_DATAGRAM);
        // "Continuation required" stays on a request and comes off a
        // datagram.
        assert_eq!(
            user_message_type(0xFFFF, true),
            0x4F00 | LPC_CONTINUATION_REQUIRED | LPC_REQUEST
        );
        assert_eq!(
            user_message_type(LPC_CONTINUATION_REQUIRED | LPC_DATAGRAM, false),
            LPC_DATAGRAM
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

        // Server receives LPC_CONNECTION_REQUEST on conn port.
        let req = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(req.id, conn_mid);
        assert_eq!(req.msg_type, LPC_CONNECTION_REQUEST);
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
        let (req_mid, wake_req) = eng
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
        assert_eq!(rep.payload, b"pong");

        // Client closes -> wakes client, sends LPC_PORT_CLOSED to conn, and
        // marks peer server disconnected (receiving on closed client returns PortClosed;
        // receiving on merely disconnected server waits -> Ok(None)).
        let wakes = eng.close_port(client);
        assert!(wakes.iter().any(|w| w.port == Some(conn)));
        assert!(wakes.iter().any(|w| w.port == Some(client)));
        let closed = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(closed.msg_type, LPC_PORT_CLOSED);
        assert_eq!(closed.port_context, 0xCAFE);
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

        // Cancel a pending request.
        let (m1, _) = eng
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
        let (w, dropped, _) = eng.cancel_message(client, m1).unwrap();
        assert_eq!(w.waiter, Some(0x20));
        assert!(dropped.is_empty());
        assert_eq!(eng.take_reply(m1), Some(ReplyOutcome::Canceled));
        assert!(eng.try_receive(conn).unwrap().is_none());

        // Disconnect while a second request is pending.
        let (m2, _) = eng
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
        let wakes = eng.close_port(conn);
        assert!(wakes.iter().any(|w| w.waiter == Some(0x30)));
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
        let (m1, _) = eng
            .send_message(
                client,
                LPC_DATAGRAM,
                0,
                1,
                2,
                0,
                b"h1".to_vec(),
                None,
                &mut Some(h1),
                false,
                &mut None,
                SECURITY_IMPERSONATION,
                &mut (),
            )
            .unwrap();
        let (_, dropped1, _) = eng.cancel_message(client, m1).unwrap();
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
        let (msg_id, wake) = eng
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
        assert_eq!(received.id, msg_id);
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
        let (msg_id, wake) = eng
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
        assert_eq!(received.id, msg_id);
        assert_eq!(received.payload, b"with a client");
    }

    #[test]
    fn port_info_impersonation_defaults_and_authorization_edges() {
        let mut eng = TestEngine::default();
        // max_message_len == 0 defaults to 65536.
        let conn = eng.create_connection_port(0x10, 0).unwrap();
        assert_eq!(eng.basic_info(conn), Ok((0x10, 0, 0, 65536)));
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
                0,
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

        // msg_type == 0 defaults to LPC_REQUEST when expects_reply, LPC_DATAGRAM otherwise.
        let (req_id, _) = eng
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
        let m = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(m.msg_type, LPC_REQUEST);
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
        let (dg_id, _) = eng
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
        let dg = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(dg.msg_type, LPC_DATAGRAM);
        // Canceling an already-dequeued non-pending message returns Wake::none().
        let (cw, ch, _) = eng.cancel_message(client, dg_id).unwrap();
        assert_eq!(cw.waiter, None);
        assert!(ch.is_empty());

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
        let (sreq1, _) = eng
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
        let cmsg = eng.try_receive(client).unwrap().unwrap();
        assert_eq!(cmsg.id, sreq1);
        assert_eq!(cmsg.msg_type, LPC_REQUEST);
        assert_eq!(eng.abandon_pending(sreq1), (None, Some(0x60)));
        assert_eq!(eng.abandon_pending(MessageId(9999)), (None, None));

        // Second ServerComm -> ClientComm request remains pending across remove_port(client).
        let (sreq2, _) = eng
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
        assert!(eng.close_port(PortId(999)).is_empty());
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
        let w_srv = eng.close_port(s1);
        assert!(w_srv.iter().any(|w| w.port == Some(s1)));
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
                0,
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
        let (child_req, _) = eng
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
        let w_conn = eng.close_port(conn2);
        assert!(w_conn.iter().any(|w| w.waiter == Some(0x88)));
        assert_eq!(eng.take_reply(child_req), Some(ReplyOutcome::Disconnected));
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

        let (msg_a, _) = eng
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

        // Unrelated ports (client_b, conn_b) must NOT be able to cancel msg_a.
        assert_eq!(
            eng.cancel_message(client_b, msg_a),
            Err(AlpcError::NotFound)
        );
        assert_eq!(eng.cancel_message(conn_b, msg_a), Err(AlpcError::NotFound));
        // Message must still be intact in conn_a's inbox and pending.
        assert!(eng.has_messages(conn_a));
        assert!(eng.is_pending_reply(srv_a, msg_a));

        // The server group (srv_a) or sender (client_a) CAN cancel msg_a.
        let (w, _, _) = eng.cancel_message(srv_a, msg_a).unwrap();
        assert_eq!(w.waiter, Some(0xA1));
        assert_eq!(eng.take_reply(msg_a), Some(ReplyOutcome::Canceled));
        assert!(!eng.has_messages(conn_a));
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
        let (mid, wake_req) = eng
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
        assert_eq!(wake_req.port, Some(conn));

        let req = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(req.id, mid);
        assert_eq!(req.impersonation_level, 1);
        assert_eq!(req.message_context, 0xABCD);

        // Server replies; client wakes via inbox + IOCP with preserved `MessageContext`.
        let wake_rep = eng
            .send_reply(
                srv,
                mid,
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
        assert_eq!(rep.msg_type, LPC_REPLY);
        assert_eq!(rep.message_context, 0xABCD);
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
        let (mid, wake_m) = eng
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
        eng.set_message_extra_handles(wake_m.port, mid, &mut vec![h2]);
        let (cw, drained, _) = eng.cancel_message(client, mid).unwrap();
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
        let (m1, _) = eng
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
        let (w_cancel, _, _) = eng.cancel_message(client, m1).unwrap();
        assert_eq!(w_cancel, Wake::none());
        assert!(eng.pending.is_empty());

        // Async request active when server connection closes: pending slot
        // must be reclaimed WITHOUT posting a bare IOCP packet (Windows never
        // posts an IOCP packet without queueing a message).
        let (_m2, _) = eng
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
        assert_eq!(eng.pending.len(), 1);
        let wakes = eng.close_port(conn);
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
        let (mid, _) = eng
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
        assert!(req_waiter.is_none());

        // Requeue test: dequeue and push back to front preserves order.
        let m = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(m.id, mid);
        assert!(eng.requeue_front(conn, m).is_none());
        let m2 = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(m2.id, mid);
        assert_eq!(m2.payload, b"hello");

        // Closing `ServerComm` wakes the pending client waiter with Disconnected.
        let wakes = eng.close_port(srv);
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
                    if let Ok((mid, _)) = eng.send_message(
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
                        msg_ids.push(mid);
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
        let (mid, wake) = eng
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
        eng.set_message_extra_handles(wake.port, mid, &mut extra);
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
        let wakes = eng.close_port(conn);
        assert!(wakes.iter().any(|w| w.port == Some(cli_unans)));
        assert_eq!(eng.try_receive(conn), Err(AlpcError::PortClosed));
        let canceled = eng.try_receive(cli_unans).unwrap().unwrap();
        assert_eq!(canceled.msg_type, LPC_CANCELED);
        assert_eq!(canceled.id, cm2);
        let _ = eng.remove_port(cli_unans);
        let _ = eng.remove_port(conn);
    }
}
