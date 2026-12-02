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

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use nk_ntabi::alpc::{
    LPC_CANCELED, LPC_CONNECTION_REPLY, LPC_CONNECTION_REQUEST, LPC_DATAGRAM, LPC_PORT_CLOSED,
    LPC_REPLY, LPC_REQUEST,
};

/// Unique non-zero identifier for an ALPC port inside the [`Engine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortId(pub u64);

/// Unique non-zero message ID assigned to every sent ALPC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(pub u32);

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
    ClientComm {
        conn: PortId,
        peer_server: Option<PortId>,
    },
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

/// A queued ALPC message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: MessageId,
    pub msg_type: u16,
    pub data_info_offset: u16,
    pub client_pid: usize,
    pub client_tid: usize,
    pub callback_id: usize,
    pub port_context: usize,
    pub message_context: usize,
    pub sequence: u32,
    /// Permitted impersonation level for this message (clamped by sender's QoS).
    pub impersonation_level: u32,
    /// Port that originated this message (used for sender queries / reply routing).
    pub source_port: PortId,
    /// Reply target if this message expects a reply.
    pub expects_reply: bool,
    pub payload: Vec<u8>,
    pub view: Option<ViewTransfer>,
    pub handle: Option<HandleTransfer>,
    /// Additional handles beyond `handle` for indirect multi-handle transfers
    /// (`ALPC_HANDLEFLG_DUPLICATE_INDIRECT`). Empty (zero-alloc) for normal messages.
    pub extra_handles: Vec<HandleTransfer>,
}

/// Outcome of a synchronous reply or connection wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyOutcome {
    /// Reply arrived with message data.
    Replied(Message),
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
    MessageTooLong,
    ReplyMismatch,
    NotFound,
    NoMemory,
    QuotaExceeded,
}

/// Per-port state inside [`Engine`].
struct PortState {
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
    /// Incoming messages queued for receivers on this port.
    inbox: VecDeque<Message>,
    /// Opaque IOCP association (kernel object pointer + completion key).
    iocp: Option<(usize, usize)>,
    /// Opaque kernel callback association (`PCALLBACK_OBJECT` + context).
    callback: Option<(usize, usize)>,
}

/// A pending synchronous request or connection awaiting a reply.
struct PendingSlot {
    id: MessageId,
    /// Port waiting for this reply (`ClientComm` for connect/client requests,
    /// `ServerComm` or `Connection` for server-to-client requests).
    waiter_port: PortId,
    /// Target port expected to answer (`Connection` or `ClientComm`).
    responder_port: PortId,
    /// Whether this is a connection request (`NtAlpcConnectPort`).
    is_connect: bool,
    /// Opaque kernel waiter token (e.g., address of stack `KEVENT` to signal),
    /// or `0` for an asynchronous ALPC request whose reply is delivered to
    /// `waiter_port`'s inbox / associated IOCP.
    waiter_token: usize,
    /// Client's `ALPC_CONTEXT_ATTR.MessageContext` to echo on async replies.
    message_context: usize,
    /// Client's `PORT_MESSAGE.ClientViewSizeOrCallbackId` to echo on async replies.
    callback_id: usize,
    /// Completed outcome once resolved (`None` while still pending).
    outcome: Option<ReplyOutcome>,
}

/// A notification the kernel should deliver after dropping the engine lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wake {
    /// Port whose waitable event / IOCP should be signaled, if any.
    pub port: Option<PortId>,
    /// Associated IOCP `(body, completion_key)` if the destination port has one.
    pub iocp: Option<(usize, usize)>,
    /// Associated kernel callback `(callback_body, callback_context)` if the
    /// destination port has one (`AlpcRegisterCallbackInformation`).
    pub callback: Option<(usize, usize)>,
    /// Opaque waiter token (e.g. `KEVENT` pointer) of a resolved pending slot.
    pub waiter_token: Option<usize>,
}

impl Wake {
    const NONE: Self = Self {
        port: None,
        iocp: None,
        callback: None,
        waiter_token: None,
    };
}

/// Pure ALPC state machine.
pub struct Engine {
    next_port: u64,
    next_msg: u32,
    ports: Vec<PortState>,
    pending: Vec<PendingSlot>,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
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

    fn port(&self, id: PortId) -> Option<&PortState> {
        self.ports.iter().find(|p| p.id == id)
    }

    fn port_mut(&mut self, id: PortId) -> Option<&mut PortState> {
        self.ports.iter_mut().find(|p| p.id == id)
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
            inbox: VecDeque::new(),
            iocp: None,
            callback: None,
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

    /// Whether `port_id` has been marked disconnected.
    pub fn is_disconnected(&self, port_id: PortId) -> bool {
        self.port(port_id).is_none_or(|p| p.disconnected)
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
                PortRole::ClientComm { conn, peer_server },
                PortRole::ServerComm {
                    conn: oconn, peer, ..
                },
            ) => conn == oconn && (peer == caller_port || peer_server == Some(owner_port)),
            (
                PortRole::ServerComm { conn, peer, .. },
                PortRole::ClientComm {
                    conn: oconn,
                    peer_server,
                },
            ) => conn == oconn && (peer == owner_port || peer_server == Some(caller_port)),
            (PortRole::ClientComm { conn, .. }, PortRole::Connection) => conn == owner_port,
            (PortRole::Connection, PortRole::ClientComm { conn, .. }) => conn == caller_port,
            _ => false,
        }
    }

    /// Associate an I/O completion port with `port_id`
    /// (`AlpcAssociateCompletionPortInformation`).
    pub fn associate_iocp(
        &mut self,
        port_id: PortId,
        iocp: Option<(usize, usize)>,
    ) -> Result<(), AlpcError> {
        let p = self.port_mut(port_id).ok_or(AlpcError::InvalidPort)?;
        p.iocp = iocp;
        Ok(())
    }

    /// Associate a kernel callback object + context with `port_id`
    /// (`AlpcRegisterCallbackInformation`, kernel-mode only).
    pub fn associate_callback(
        &mut self,
        port_id: PortId,
        callback: Option<(usize, usize)>,
    ) -> Result<(), AlpcError> {
        let p = self.port_mut(port_id).ok_or(AlpcError::InvalidPort)?;
        p.callback = callback;
        Ok(())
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
        self.port(port_id).is_some_and(|p| !p.inbox.is_empty())
    }

    /// Initiate a client connection to `conn_port` (`NtAlpcConnectPort(Ex)` /
    /// `NtConnectPort`). Creates the `ClientComm` port, enqueues an
    /// `LPC_CONNECTION_REQUEST` onto `conn_port`, and registers a pending
    /// connection slot.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_connect(
        &mut self,
        conn_port: PortId,
        client_pid: usize,
        client_tid: usize,
        payload: Vec<u8>,
        view: Option<ViewTransfer>,
        waiter_token: usize,
        flags: u32,
        max_message_len: usize,
    ) -> Result<(PortId, MessageId, Wake), AlpcError> {
        let (conn_max, conn_iocp, conn_cb) = {
            let c = self.port(conn_port).ok_or(AlpcError::InvalidPort)?;
            if c.disconnected || !matches!(c.role, PortRole::Connection) {
                return Err(AlpcError::Disconnected);
            }
            if c.inbox.len() >= c.max_inbox_messages
                || c.queued_bytes.saturating_add(payload.len()) > c.max_inbox_bytes
            {
                return Err(AlpcError::QuotaExceeded);
            }
            (c.max_message_len, c.iocp, c.callback)
        };
        let eff_max = if max_message_len == 0 {
            conn_max
        } else {
            max_message_len.min(conn_max)
        };
        if payload.len() > eff_max {
            return Err(AlpcError::MessageTooLong);
        }

        let client_id = self.alloc_port_id();
        let msg_id = self.alloc_msg_id();

        self.ports.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
        self.pending
            .try_reserve(1)
            .map_err(|_| AlpcError::NoMemory)?;
        self.ports.push(PortState {
            id: client_id,
            role: PortRole::ClientComm {
                conn: conn_port,
                peer_server: None,
            },
            flags,
            max_message_len: eff_max,
            max_inbox_messages: DEFAULT_MAX_INBOX_MESSAGES,
            max_inbox_bytes: DEFAULT_MAX_INBOX_BYTES.max(eff_max),
            queued_bytes: 0,
            impersonation_level: SECURITY_IMPERSONATION,
            sequence_no: 0,
            disconnected: false,
            inbox: VecDeque::new(),
            iocp: None,
            callback: None,
        });

        self.pending.push(PendingSlot {
            id: msg_id,
            waiter_port: client_id,
            responder_port: conn_port,
            is_connect: true,
            waiter_token,
            message_context: 0,
            callback_id: 0,
            outcome: None,
        });

        let c = self.port_mut(conn_port).expect("validated above");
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
            impersonation_level: SECURITY_IMPERSONATION,
            source_port: client_id,
            expects_reply: true,
            payload,
            view,
            handle: None,
            extra_handles: Vec::new(),
        });

        Ok((
            client_id,
            msg_id,
            Wake {
                port: Some(conn_port),
                iocp: conn_iocp,
                callback: conn_cb,
                waiter_token: None,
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
    ) -> Result<(Option<PortId>, Wake), AlpcError> {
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

        let client_port = self.pending[slot_idx].waiter_port;
        let waiter_token = self.pending[slot_idx].waiter_token;
        let msg_ctx = self.pending[slot_idx].message_context;
        let cb_id = self.pending[slot_idx].callback_id;

        if !accept {
            if waiter_token == 0 {
                // Asynchronous connection refusal: deliver `LPC_PORT_CLOSED`
                // directly into `client_port`'s inbox before marking it
                // disconnected so the client receives the refusal via IOCP/inbox.
                self.pending.swap_remove(slot_idx);
                let mut wake = Wake::NONE;
                if let Some(cp) = self.port_mut(client_port) {
                    cp.sequence_no = cp.sequence_no.wrapping_add(1);
                    let seq = cp.sequence_no;
                    cp.queued_bytes = cp.queued_bytes.saturating_add(reply_payload.len());
                    cp.inbox.push_back(Message {
                        id: msg_id,
                        msg_type: LPC_PORT_CLOSED,
                        data_info_offset: 0,
                        client_pid: 0,
                        client_tid: 0,
                        callback_id: cb_id,
                        port_context: 0,
                        message_context: msg_ctx,
                        sequence: seq,
                        impersonation_level: SECURITY_IMPERSONATION,
                        source_port: conn_port,
                        expects_reply: false,
                        payload: reply_payload,
                        view: None,
                        handle: None,
                        extra_handles: Vec::new(),
                    });
                    cp.disconnected = true;
                    wake = Wake {
                        port: Some(client_port),
                        iocp: cp.iocp,
                        callback: cp.callback,
                        waiter_token: None,
                    };
                }
                return Ok((None, wake));
            }
            if let Some(cp) = self.port_mut(client_port) {
                cp.disconnected = true;
            }
            self.pending[slot_idx].outcome = Some(ReplyOutcome::Refused {
                payload: reply_payload,
            });
            return Ok((
                None,
                Wake {
                    port: None,
                    iocp: None,
                    callback: None,
                    waiter_token: Some(waiter_token),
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
            inbox: VecDeque::new(),
            iocp: None,
            callback: None,
        });

        if let Some(cp) = self.port_mut(client_port) {
            cp.role = PortRole::ClientComm {
                conn: conn_port,
                peer_server: Some(server_comm),
            };
        }

        if waiter_token == 0 {
            // Asynchronous connection acceptance: deliver `LPC_CONNECTION_REPLY`
            // into `client_port`'s inbox and wake its wait event / IOCP / callback.
            self.pending.swap_remove(slot_idx);
            let mut wake = Wake::NONE;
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
                });
                wake = Wake {
                    port: Some(client_port),
                    iocp: cp.iocp,
                    callback: cp.callback,
                    waiter_token: None,
                };
            }
            return Ok((Some(server_comm), wake));
        }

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
                waiter_token: Some(waiter_token),
            },
        ))
    }

    /// Pop the next queued message from `port_id`'s inbox (if any). Once the
    /// inbox of a disconnected port is drained, returns `Err(Disconnected)`.
    pub fn try_receive(&mut self, port_id: PortId) -> Result<Option<Message>, AlpcError> {
        let p = self.port_mut(port_id).ok_or(AlpcError::InvalidPort)?;
        if let Some(msg) = p.inbox.pop_front() {
            p.queued_bytes = p.queued_bytes.saturating_sub(msg.payload.len());
            return Ok(Some(msg));
        }
        if p.disconnected {
            return Err(AlpcError::Disconnected);
        }
        Ok(None)
    }

    /// Send a reply to an existing pending request (`msg_id`).
    #[allow(clippy::too_many_arguments)]
    pub fn send_reply(
        &mut self,
        sender_port: PortId,
        msg_id: MessageId,
        client_pid: usize,
        client_tid: usize,
        payload: Vec<u8>,
        view: Option<ViewTransfer>,
        handle: Option<HandleTransfer>,
    ) -> Result<Wake, AlpcError> {
        let sender = self.port(sender_port).ok_or(AlpcError::InvalidPort)?;
        let sender_imp = sender.impersonation_level;
        let conn_of_sender = match sender.role {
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

        let waiter_token = self.pending[slot_idx].waiter_token;
        if waiter_token == 0 {
            // Asynchronous ALPC request: deliver `LPC_REPLY` directly into
            // `waiter_port`'s inbox (or its parent `Connection` port's inbox
            // when `waiter_port` is a `ServerComm` port) and wake its event /
            // associated IOCP.
            let slot = self.pending.swap_remove(slot_idx);
            let waiter_port = slot.waiter_port;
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
            let (dest_iocp, dest_cb) = {
                let d = self.port(deliver_port).ok_or(AlpcError::Disconnected)?;
                if d.disconnected {
                    return Err(AlpcError::Disconnected);
                }
                (d.iocp, d.callback)
            };
            let d = self.port_mut(deliver_port).expect("validated above");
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
                impersonation_level: sender_imp,
                source_port: sender_port,
                expects_reply: false,
                payload,
                view,
                handle,
                extra_handles: Vec::new(),
            });
            return Ok(Wake {
                port: Some(deliver_port),
                iocp: dest_iocp,
                callback: dest_cb,
                waiter_token: None,
            });
        }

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
            impersonation_level: sender_imp,
            source_port: sender_port,
            expects_reply: false,
            payload,
            view,
            handle,
            extra_handles: Vec::new(),
        }));

        Ok(Wake {
            port: None,
            iocp: None,
            callback: None,
            waiter_token: Some(waiter_token),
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

    /// Update the `callback_id` recorded on a pending request slot and its
    /// queued inbox message (used for async ALPC requests carrying a caller
    /// `CallbackId`).
    pub fn set_pending_callback_id(&mut self, msg_id: MessageId, callback_id: usize) {
        if let Some(slot) = self.pending.iter_mut().find(|s| s.id == msg_id) {
            slot.callback_id = callback_id;
        }
    }

    /// Send a new request or datagram from `sender_port` to its peer (or to the
    /// listening connection port if sent from a `ClientComm`).
    ///
    /// When `expects_reply` is true, registers a pending reply slot with
    /// `waiter_token` and returns its assigned [`MessageId`].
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
        handle: Option<HandleTransfer>,
        expects_reply: bool,
        waiter_token: usize,
    ) -> Result<(MessageId, Wake), AlpcError> {
        self.send_message_inner(
            sender_port,
            msg_type,
            data_info_offset,
            client_pid,
            client_tid,
            message_context,
            payload,
            view,
            handle,
            expects_reply,
            waiter_token,
            false,
        )
    }

    /// Kernel-mode `send_message`: also permits sending directly to a
    /// [`PortRole::Connection`] port (as `win32kfull` does via
    /// `LpcSendWaitReceivePort(CsrApiPort, ...)` to request system threads
    /// from `csrss.exe`).
    #[allow(clippy::too_many_arguments)]
    pub fn send_message_kernel(
        &mut self,
        sender_port: PortId,
        msg_type: u16,
        data_info_offset: u16,
        client_pid: usize,
        client_tid: usize,
        message_context: usize,
        payload: Vec<u8>,
        view: Option<ViewTransfer>,
        handle: Option<HandleTransfer>,
        expects_reply: bool,
        waiter_token: usize,
    ) -> Result<(MessageId, Wake), AlpcError> {
        self.send_message_inner(
            sender_port,
            msg_type,
            data_info_offset,
            client_pid,
            client_tid,
            message_context,
            payload,
            view,
            handle,
            expects_reply,
            waiter_token,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn send_message_inner(
        &mut self,
        sender_port: PortId,
        msg_type: u16,
        data_info_offset: u16,
        client_pid: usize,
        client_tid: usize,
        message_context: usize,
        payload: Vec<u8>,
        view: Option<ViewTransfer>,
        handle: Option<HandleTransfer>,
        expects_reply: bool,
        waiter_token: usize,
        allow_connection_send: bool,
    ) -> Result<(MessageId, Wake), AlpcError> {
        let (dest_port, port_context, max_len, sender_imp) = {
            let p = self.port(sender_port).ok_or(AlpcError::InvalidPort)?;
            if p.disconnected {
                return Err(AlpcError::Disconnected);
            }
            match p.role {
                PortRole::ClientComm { conn, peer_server } => {
                    let ctx = peer_server
                        .and_then(|sp| self.port(sp))
                        .and_then(|sp| match sp.role {
                            PortRole::ServerComm { port_context, .. } => Some(port_context),
                            _ => None,
                        })
                        .unwrap_or(0);
                    (conn, ctx, p.max_message_len, p.impersonation_level)
                }
                PortRole::ServerComm { peer, .. } => {
                    (peer, 0, p.max_message_len, p.impersonation_level)
                }
                PortRole::Connection if allow_connection_send => {
                    (sender_port, 0, p.max_message_len, p.impersonation_level)
                }
                PortRole::Connection => return Err(AlpcError::InvalidPort),
            }
        };

        if payload.len() > max_len {
            return Err(AlpcError::MessageTooLong);
        }

        let (dest_iocp, dest_cb) = {
            let d = self.port(dest_port).ok_or(AlpcError::Disconnected)?;
            if d.disconnected {
                return Err(AlpcError::Disconnected);
            }
            if d.inbox.len() >= d.max_inbox_messages
                || d.queued_bytes.saturating_add(payload.len()) > d.max_inbox_bytes
            {
                return Err(AlpcError::QuotaExceeded);
            }
            (d.iocp, d.callback)
        };

        let msg_id = self.alloc_msg_id();
        let eff_type = if (msg_type & 0xFF) != 0 {
            msg_type
        } else if expects_reply {
            LPC_REQUEST | (msg_type & 0xFF00)
        } else {
            LPC_DATAGRAM
        };

        if expects_reply {
            self.pending
                .try_reserve(1)
                .map_err(|_| AlpcError::NoMemory)?;
            self.pending.push(PendingSlot {
                id: msg_id,
                waiter_port: sender_port,
                responder_port: dest_port,
                is_connect: false,
                waiter_token,
                message_context,
                callback_id: 0,
                outcome: None,
            });
        }

        let d = self.port_mut(dest_port).expect("validated above");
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
            impersonation_level: sender_imp,
            source_port: sender_port,
            expects_reply,
            payload,
            view,
            handle,
            extra_handles: Vec::new(),
        });

        Ok((
            msg_id,
            Wake {
                port: Some(dest_port),
                iocp: dest_iocp,
                callback: dest_cb,
                waiter_token: None,
            },
        ))
    }

    /// Take the resolved outcome of a pending wait (`msg_id`), removing the
    /// slot if resolved. Returns `None` if still pending.
    pub fn take_reply(&mut self, msg_id: MessageId) -> Option<ReplyOutcome> {
        let idx = self.pending.iter().position(|s| s.id == msg_id)?;
        self.pending[idx].outcome.as_ref()?;
        let slot = self.pending.swap_remove(idx);
        slot.outcome
    }

    /// Attach additional indirect handles (`ALPC_HANDLEFLG_DUPLICATE_INDIRECT`)
    /// to an already-enqueued inbox message or resolved pending reply.
    pub fn set_message_extra_handles(
        &mut self,
        dest_port: Option<PortId>,
        msg_id: MessageId,
        extra: Vec<HandleTransfer>,
    ) {
        if extra.is_empty() {
            return;
        }
        if let Some(dp) = dest_port
            && let Some(p) = self.port_mut(dp)
            && let Some(m) = p.inbox.iter_mut().rev().find(|m| m.id == msg_id)
        {
            m.extra_handles = extra;
            return;
        }
        if let Some(slot) = self.pending.iter_mut().find(|s| s.id == msg_id)
            && let Some(ReplyOutcome::Replied(ref mut m)) = slot.outcome
        {
            m.extra_handles = extra;
        }
    }

    /// Remove a pending slot on caller timeout (so late replies don't leak).
    pub fn abandon_pending(&mut self, msg_id: MessageId) -> Option<ReplyOutcome> {
        let idx = self.pending.iter().position(|s| s.id == msg_id)?;
        let slot = self.pending.swap_remove(idx);
        slot.outcome
    }

    /// Cancel an in-flight message (`NtAlpcCancelMessage`). Enforces that
    /// `caller_port` is authorized to cancel `msg_id` (the sender, receiver,
    /// or a port in the same server group as the receiver). Removes it from
    /// its inbox if not yet dequeued, wakes any waiting sender with `Canceled`,
    /// and returns any unconsumed transferred handle so the caller can
    /// dereference it.
    pub fn cancel_message(
        &mut self,
        caller_port: PortId,
        msg_id: MessageId,
    ) -> Result<(Wake, Vec<HandleTransfer>), AlpcError> {
        if self.port(caller_port).is_none() {
            return Err(AlpcError::InvalidPort);
        }
        let mut found_in_inbox = false;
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
                found_in_inbox = true;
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
        if let Some((p_idx, m_pos)) = inbox_loc
            && let Some(removed) = self.ports[p_idx].inbox.remove(m_pos)
        {
            self.ports[p_idx].queued_bytes = self.ports[p_idx]
                .queued_bytes
                .saturating_sub(removed.payload.len());
            if let Some(ht) = removed.handle {
                dropped_handles.push(ht);
            }
            dropped_handles.extend(removed.extra_handles);
        }
        if let Some(s_idx) = pending_idx {
            if self.pending[s_idx].waiter_token == 0 {
                // Async pending request/connect: no synchronous waiter will
                // call `take_reply`, so remove the slot now to prevent leaking.
                self.pending.swap_remove(s_idx);
                return Ok((Wake::NONE, dropped_handles));
            }
            let slot = &mut self.pending[s_idx];
            slot.outcome = Some(ReplyOutcome::Canceled);
            return Ok((
                Wake {
                    port: None,
                    iocp: None,
                    callback: None,
                    waiter_token: Some(slot.waiter_token),
                },
                dropped_handles,
            ));
        }
        let _ = found_in_inbox;
        Ok((Wake::NONE, dropped_handles))
    }

    /// Disconnect a port (`NtAlpcDisconnectPort` or handle teardown).
    ///
    /// Fails any pending waiters whose responder is this port, wakes any
    /// receive-only waiters blocked on this port or its disconnected peers, and
    /// notifies the server's connection port with `LPC_PORT_CLOSED` when a
    /// `ClientComm` disconnects.
    pub fn disconnect(&mut self, port_id: PortId) -> Vec<Wake> {
        let mut wakes = Vec::new();
        let role = {
            let Some(p) = self.port_mut(port_id) else {
                return wakes;
            };
            if p.disconnected {
                return wakes;
            }
            p.disconnected = true;
            p.role
        };

        // Wake any receive-only waiter blocked on `port_id` itself.
        wakes.push(Wake {
            port: Some(port_id),
            iocp: None,
            callback: None,
            waiter_token: None,
        });

        // Wake all waiters waiting on replies from `port_id` (or its peer).
        // Remove async slots (`waiter_token == 0`) immediately so they cannot
        // leak, and notify their waiter ports (including any IOCP/callback).
        let mut async_wake_ports = Vec::new();
        let mut i = 0;
        while i < self.pending.len() {
            if self.pending[i].outcome.is_none()
                && (self.pending[i].responder_port == port_id
                    || self.pending[i].waiter_port == port_id)
            {
                if self.pending[i].waiter_token == 0 {
                    let slot = self.pending.swap_remove(i);
                    if !async_wake_ports.contains(&slot.waiter_port) {
                        async_wake_ports.push(slot.waiter_port);
                    }
                    continue;
                }
                self.pending[i].outcome = Some(ReplyOutcome::Disconnected);
                wakes.push(Wake {
                    port: None,
                    iocp: None,
                    callback: None,
                    waiter_token: Some(self.pending[i].waiter_token),
                });
            }
            i += 1;
        }
        for wp in async_wake_ports {
            if let Some(p) = self.port(wp) {
                wakes.push(Wake {
                    port: Some(wp),
                    iocp: p.iocp,
                    callback: p.callback,
                    waiter_token: None,
                });
            }
        }

        // Notify peer on disconnect.
        match role {
            PortRole::ClientComm { conn, peer_server } => {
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
                    wakes.push(Wake {
                        port: Some(sp_id),
                        iocp: None,
                        callback: None,
                        waiter_token: None,
                    });
                }
                let msg_id = self.alloc_msg_id();
                if let Some(c) = self.port_mut(conn)
                    && !c.disconnected
                {
                    c.sequence_no = c.sequence_no.wrapping_add(1);
                    let seq = c.sequence_no;
                    let iocp = c.iocp;
                    let cb = c.callback;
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
                    });
                    wakes.push(Wake {
                        port: Some(conn),
                        iocp,
                        callback: cb,
                        waiter_token: None,
                    });
                }
            }
            PortRole::ServerComm { peer, .. } => {
                if let Some(cp) = self.port_mut(peer) {
                    cp.disconnected = true;
                    wakes.push(Wake {
                        port: Some(peer),
                        iocp: None,
                        callback: None,
                        waiter_token: None,
                    });
                }
            }
            PortRole::Connection => {
                // Mark all child comm ports disconnected as well and wake them.
                let mut child_peers = Vec::new();
                for p in &mut self.ports {
                    match p.role {
                        PortRole::ClientComm { conn, .. } | PortRole::ServerComm { conn, .. }
                            if conn == port_id =>
                        {
                            p.disconnected = true;
                            child_peers.push(p.id);
                            wakes.push(Wake {
                                port: Some(p.id),
                                iocp: None,
                                callback: None,
                                waiter_token: None,
                            });
                        }
                        _ => {}
                    }
                }
                let mut async_child_wakes = Vec::new();
                let mut i = 0;
                while i < self.pending.len() {
                    if self.pending[i].outcome.is_none()
                        && child_peers.contains(&self.pending[i].waiter_port)
                    {
                        if self.pending[i].waiter_token == 0 {
                            let slot = self.pending.swap_remove(i);
                            if !async_child_wakes.contains(&slot.waiter_port) {
                                async_child_wakes.push(slot.waiter_port);
                            }
                            continue;
                        }
                        self.pending[i].outcome = Some(ReplyOutcome::Disconnected);
                        wakes.push(Wake {
                            port: None,
                            iocp: None,
                            callback: None,
                            waiter_token: Some(self.pending[i].waiter_token),
                        });
                    }
                    i += 1;
                }
                for wp in async_child_wakes {
                    if let Some(p) = self.port(wp) {
                        wakes.push(Wake {
                            port: Some(wp),
                            iocp: p.iocp,
                            callback: p.callback,
                            waiter_token: None,
                        });
                    }
                }
            }
        }
        wakes
    }

    /// Permanently remove `port_id` from the engine (on object delete),
    /// returning both wake notifications and any unconsumed `HandleTransfer`s
    /// from drained inbox or pending-reply messages so the kernel can release
    /// their object references.
    pub fn remove_port(&mut self, port_id: PortId) -> (Vec<Wake>, Vec<HandleTransfer>) {
        let wakes = self.disconnect(port_id);
        let mut dropped_handles = Vec::new();
        if let Some(pos) = self.ports.iter().position(|p| p.id == port_id) {
            let mut removed = self.ports.swap_remove(pos);
            while let Some(msg) = removed.inbox.pop_front() {
                if let Some(ht) = msg.handle {
                    dropped_handles.push(ht);
                }
                dropped_handles.extend(msg.extra_handles);
            }
        }
        // Drain any orphaned resolved pending replies targeting `port_id`.
        let mut i = 0;
        while i < self.pending.len() {
            if self.pending[i].waiter_port == port_id
                && (self.pending[i].outcome.is_some() || self.pending[i].waiter_token == 0)
            {
                let slot = self.pending.swap_remove(i);
                if let Some(ReplyOutcome::Replied(msg)) = slot.outcome {
                    if let Some(ht) = msg.handle {
                        dropped_handles.push(ht);
                    }
                    dropped_handles.extend(msg.extra_handles);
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
        (wakes, dropped_handles)
    }
}

/// Keep `LPC_CANCELED` and `LPC_CONNECTION_REPLY` referenced for completeness.
pub const _USED_CONSTS: (u16, u16) = (LPC_CANCELED, LPC_CONNECTION_REPLY);

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn connect_accept_request_reply_and_disconnect_lifecycle() {
        let mut eng = Engine::new();
        let conn = eng.create_connection_port(0, 4096).unwrap();
        eng.associate_iocp(conn, Some((0x1111, 0x2222))).unwrap();

        // Client initiates connect with payload.
        let (client, conn_mid, wake) = eng
            .begin_connect(conn, 100, 104, b"hello-sm".to_vec(), None, 0xA000, 0, 4096)
            .unwrap();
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
        assert_eq!(wake_acc.waiter_token, Some(0xA000));
        assert_eq!(
            eng.take_reply(conn_mid),
            Some(ReplyOutcome::Accepted {
                server_comm: srv,
                payload: b"welcome".to_vec(),
                view: None,
            })
        );

        // Client sends synchronous request.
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
                None,
                true,
                0xB000,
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
            .send_reply(conn, req_mid, 4, 8, b"pong".to_vec(), None, None)
            .unwrap();
        assert_eq!(wake_rep.waiter_token, Some(0xB000));
        let Some(ReplyOutcome::Replied(rep)) = eng.take_reply(req_mid) else {
            panic!("expected reply");
        };
        assert_eq!(rep.msg_type, LPC_REPLY);
        assert_eq!(rep.payload, b"pong");

        // Client disconnects -> wakes client, peer server, and sends LPC_PORT_CLOSED to conn.
        let wakes = eng.disconnect(client);
        assert!(wakes.iter().any(|w| w.port == Some(conn)));
        assert!(wakes.iter().any(|w| w.port == Some(srv)));
        assert!(wakes.iter().any(|w| w.port == Some(client)));
        let closed = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(closed.msg_type, LPC_PORT_CLOSED);
        assert_eq!(closed.port_context, 0xCAFE);
        // Receive-only waiter on disconnected client/server comm gets Disconnected.
        assert_eq!(eng.try_receive(client), Err(AlpcError::Disconnected));
        assert_eq!(eng.try_receive(srv), Err(AlpcError::Disconnected));
    }

    #[test]
    fn cancel_and_disconnect_wake_blocked_senders() {
        let mut eng = Engine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        let (client, cmid, _) = eng
            .begin_connect(conn, 1, 2, vec![], None, 0x10, 0, 1024)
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
                None,
                true,
                0x20,
            )
            .unwrap();
        let (w, dropped) = eng.cancel_message(client, m1).unwrap();
        assert_eq!(w.waiter_token, Some(0x20));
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
                None,
                true,
                0x30,
            )
            .unwrap();
        let wakes = eng.disconnect(conn);
        assert!(wakes.iter().any(|w| w.waiter_token == Some(0x30)));
        assert_eq!(eng.take_reply(m2), Some(ReplyOutcome::Disconnected));
    }

    #[test]
    fn refused_connection_returns_refused_payload() {
        let mut eng = Engine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        let (_client, cmid, _) = eng
            .begin_connect(conn, 1, 2, b"ask".to_vec(), None, 0x40, 0, 1024)
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let (srv, wake) = eng
            .accept_connect(conn, cmid, false, 0, b"denied".to_vec(), None, 0, 1024)
            .unwrap();
        assert!(srv.is_none());
        assert_eq!(wake.waiter_token, Some(0x40));
        assert_eq!(
            eng.take_reply(cmid),
            Some(ReplyOutcome::Refused {
                payload: b"denied".to_vec()
            })
        );
    }

    #[test]
    fn inbox_quota_rejects_excess_messages_and_bytes() {
        let mut eng = Engine::new();
        let conn = eng
            .create_connection_port_with_limits(0, 64, 2, 100)
            .unwrap();
        let (client, cmid, _) = eng
            .begin_connect(conn, 1, 2, vec![], None, 0x10, 0, 64)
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
            None,
            false,
            0,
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
            None,
            false,
            0,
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
                None,
                false,
                0,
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
                None,
                false,
                0,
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
            None,
            false,
            0,
        )
        .unwrap();
    }

    #[test]
    fn cancel_and_remove_port_return_dropped_handle_transfers() {
        let mut eng = Engine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        let (client, cmid, _) = eng
            .begin_connect(conn, 1, 2, vec![], None, 0x10, 0, 1024)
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
                Some(h1),
                false,
                0,
            )
            .unwrap();
        let (_, dropped1) = eng.cancel_message(client, m1).unwrap();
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
                Some(h2),
                false,
                0,
            )
            .unwrap();
        let (_, dropped_all) = eng.remove_port(conn);
        assert_eq!(dropped_all, vec![h2]);
    }

    #[test]
    fn section_and_server_group_authorization_rejects_unrelated_ports() {
        let mut eng = Engine::new();
        let conn_a = eng.create_connection_port(0, 1024).unwrap();
        let conn_b = eng.create_connection_port(0, 1024).unwrap();
        let (client_a, cmid_a, _) = eng
            .begin_connect(conn_a, 1, 2, vec![], None, 0x10, 0, 1024)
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

    #[test]
    fn kernel_send_reaches_connection_port_while_user_send_rejects_it() {
        let mut eng = Engine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        // User-mode send directly to a Connection port is rejected.
        assert_eq!(
            eng.send_message(
                conn,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"user".to_vec(),
                None,
                None,
                true,
                10,
            ),
            Err(AlpcError::InvalidPort)
        );
        // Kernel-mode send directly to a Connection port delivers to its inbox.
        let (msg_id, wake) = eng
            .send_message_kernel(
                conn,
                LPC_REQUEST,
                0,
                1,
                2,
                0,
                b"kmode".to_vec(),
                None,
                None,
                true,
                11,
            )
            .unwrap();
        assert_eq!(wake.port, Some(conn));
        let received = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(received.id, msg_id);
        assert_eq!(received.payload, b"kmode");
    }

    #[test]
    fn port_info_impersonation_defaults_and_authorization_edges() {
        let mut eng = Engine::default();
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
            eng.begin_connect(conn, 1, 2, vec![0; 17], None, 1, 0, 16),
            Err(AlpcError::MessageTooLong)
        );
        let (client, cmid, _) = eng
            .begin_connect(conn, 1, 2, b"hi".to_vec(), None, 0x10, 0, 0)
            .unwrap();
        assert!(eng.has_messages(conn));
        let _ = eng.try_receive(conn).unwrap();
        assert!(!eng.has_messages(conn));

        // begin_connect onto a non-Connection port returns Disconnected.
        assert_eq!(
            eng.begin_connect(client, 1, 2, vec![], None, 1, 0, 64),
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
            .begin_connect(tight, 1, 2, vec![1; 8], None, 1, 0, 32)
            .unwrap();
        assert_eq!(
            eng.begin_connect(tight, 1, 2, vec![2; 8], None, 2, 0, 32),
            Err(AlpcError::QuotaExceeded)
        );
    }

    #[test]
    fn server_comm_messaging_default_types_abandon_and_cleanup() {
        let mut eng = Engine::new();
        let conn = eng.create_connection_port(0, 64).unwrap();
        let (client, cmid, _) = eng
            .begin_connect(conn, 1, 2, vec![], None, 1, 0, 64)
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
                None,
                true,
                0x50,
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
            .send_reply(srv, req_id, 4, 8, b"ok".to_vec(), None, Some(h_reply))
            .unwrap();
        assert_eq!(wake_r.waiter_token, Some(0x50));

        // Client sends datagram with msg_type == 0 -> LPC_DATAGRAM.
        let (dg_id, _) = eng
            .send_message(client, 0, 0, 1, 2, 0, b"dg".to_vec(), None, None, false, 0)
            .unwrap();
        let dg = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(dg.msg_type, LPC_DATAGRAM);
        // Canceling an already-dequeued non-pending message returns Wake::NONE.
        let (cw, ch) = eng.cancel_message(client, dg_id).unwrap();
        assert_eq!(cw.waiter_token, None);
        assert!(ch.is_empty());

        // MessageTooLong check.
        assert_eq!(
            eng.send_message(client, 0, 0, 1, 2, 0, vec![0; 65], None, None, false, 0),
            Err(AlpcError::MessageTooLong)
        );

        // ServerComm sends a synchronous request to ClientComm; test abandon_pending.
        let (sreq1, _) = eng
            .send_message(srv, 0, 0, 4, 8, 0, b"cb1".to_vec(), None, None, true, 0x60)
            .unwrap();
        let cmsg = eng.try_receive(client).unwrap().unwrap();
        assert_eq!(cmsg.id, sreq1);
        assert_eq!(cmsg.msg_type, LPC_REQUEST);
        assert_eq!(eng.abandon_pending(sreq1), None);
        assert_eq!(eng.abandon_pending(MessageId(9999)), None);

        // Second ServerComm -> ClientComm request remains pending across disconnect(conn),
        // exercising child-peer pending wake on Connection disconnect.
        let (sreq2, _) = eng
            .send_message(srv, 0, 0, 4, 8, 0, b"cb2".to_vec(), None, None, true, 0x70)
            .unwrap();
        // Keep `req_id` resolved (with `h_reply`) on `client` until `remove_port(client)`.
        // Also test removing `client` drains its orphaned resolved reply handle while
        // leaving `sreq2` (whose waiter is `srv`) untouched.
        let (_, dropped_client) = eng.remove_port(client);
        assert_eq!(dropped_client, vec![h_reply]);
        // Sending on a disconnected/removed peer fails cleanly.
        assert_eq!(
            eng.send_message(srv, 0, 0, 4, 8, 0, b"x".to_vec(), None, None, false, 0),
            Err(AlpcError::Disconnected)
        );
        // Disconnecting unknown or already-disconnected port returns empty wakes.
        assert!(eng.disconnect(PortId(999)).is_empty());
        assert!(eng.disconnect(srv).is_empty());
        let _ = eng.abandon_pending(sreq2);
        let _ = eng.remove_port(srv);
        let _ = eng.remove_port(conn);

        // Separate lifecycle: disconnect(ServerComm) marks peer ClientComm disconnected,
        // and disconnect(Connection) wakes pending ServerComm child waiters.
        let conn2 = eng.create_connection_port(0, 64).unwrap();
        let (c1, m1, _) = eng
            .begin_connect(conn2, 1, 2, vec![], None, 1, 0, 64)
            .unwrap();
        let _ = eng.try_receive(conn2).unwrap();
        let (s1, _) = eng
            .accept_connect(conn2, m1, true, 0, vec![], None, 0, 64)
            .unwrap();
        let s1 = s1.unwrap();
        let _ = eng.take_reply(m1);
        let w_srv = eng.disconnect(s1);
        assert!(w_srv.iter().any(|w| w.port == Some(c1)));
        assert!(eng.is_disconnected(c1));
        assert_eq!(
            eng.send_message(c1, 0, 0, 1, 2, 0, b"x".to_vec(), None, None, false, 0),
            Err(AlpcError::Disconnected)
        );

        let (c2, m2, _) = eng
            .begin_connect(conn2, 1, 2, vec![], None, 2, 0, 64)
            .unwrap();
        let _ = eng.try_receive(conn2).unwrap();
        let (s2, _) = eng
            .accept_connect(conn2, m2, true, 0, vec![], None, 0, 64)
            .unwrap();
        let s2 = s2.unwrap();
        let _ = eng.take_reply(m2);
        let (child_req, _) = eng
            .send_message(s2, 0, 0, 4, 8, 0, b"hi".to_vec(), None, None, true, 0x88)
            .unwrap();
        let w_conn = eng.disconnect(conn2);
        assert!(w_conn.iter().any(|w| w.waiter_token == Some(0x88)));
        assert_eq!(eng.take_reply(child_req), Some(ReplyOutcome::Disconnected));
        // Sending to a disconnected destination when sender is still open:
        // create a fresh pair, disconnect conn3 without disconnecting client? Covered via remove_port cleanup.
        let _ = eng.remove_port(c1);
        let _ = eng.remove_port(s1);
        let _ = eng.remove_port(c2);
        let _ = eng.remove_port(s2);
        let _ = eng.remove_port(conn2);
    }

    #[test]
    fn cancel_message_enforces_port_ownership() {
        let mut eng = Engine::new();
        let conn_a = eng.create_connection_port(0, 256).unwrap();
        let conn_b = eng.create_connection_port(0, 256).unwrap();
        let (client_a, m_ca, _) = eng
            .begin_connect(conn_a, 10, 11, vec![], None, 1, 0, 256)
            .unwrap();
        let _ = eng.try_receive(conn_a).unwrap();
        let (srv_a, _) = eng
            .accept_connect(conn_a, m_ca, true, 0, vec![], None, 0, 256)
            .unwrap();
        let srv_a = srv_a.unwrap();
        let _ = eng.take_reply(m_ca);

        let (client_b, m_cb, _) = eng
            .begin_connect(conn_b, 20, 21, vec![], None, 2, 0, 256)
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
                None,
                true,
                0xA1,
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
        let (w, _) = eng.cancel_message(srv_a, msg_a).unwrap();
        assert_eq!(w.waiter_token, Some(0xA1));
        assert_eq!(eng.take_reply(msg_a), Some(ReplyOutcome::Canceled));
        assert!(!eng.has_messages(conn_a));
    }

    #[test]
    fn async_request_reply_delivers_to_client_inbox_and_iocp_with_context() {
        let mut eng = Engine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        let (client, cmid, _) = eng
            .begin_connect(conn, 10, 11, vec![], None, 1, 0, 1024)
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let (srv, _) = eng
            .accept_connect(conn, cmid, true, 0xCAFE, vec![], None, 0, 1024)
            .unwrap();
        let srv = srv.unwrap();
        let _ = eng.take_reply(cmid);
        eng.associate_iocp(client, Some((0x5555, 0x6666))).unwrap();

        // Client sends an async request (`expects_reply = true, waiter_token = 0`)
        // with a per-message `MessageContext` and SecurityIdentification override.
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
                None,
                true,
                0,
            )
            .unwrap();
        assert_eq!(wake_req.port, Some(conn));
        eng.set_message_impersonation(conn, mid, 1);

        let req = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(req.id, mid);
        assert_eq!(req.impersonation_level, 1);
        assert_eq!(req.message_context, 0xABCD);

        // Server replies; client wakes via inbox + IOCP with preserved `MessageContext`.
        let wake_rep = eng
            .send_reply(srv, mid, 1, 2, b"async-rep".to_vec(), None, None)
            .unwrap();
        assert_eq!(wake_rep.port, Some(client));
        assert_eq!(wake_rep.iocp, Some((0x5555, 0x6666)));
        assert_eq!(wake_rep.waiter_token, None);

        let rep = eng.try_receive(client).unwrap().unwrap();
        assert_eq!(rep.id, mid);
        assert_eq!(rep.msg_type, LPC_REPLY);
        assert_eq!(rep.message_context, 0xABCD);
        assert_eq!(rep.payload, b"async-rep");
    }

    #[test]
    fn callback_association_and_multi_handle_transfer_drain_on_cancel() {
        let mut eng = Engine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        eng.associate_callback(conn, Some((0x7000, 0x8000)))
            .unwrap();
        let (client, cmid, wake) = eng
            .begin_connect(conn, 1, 2, vec![], None, 0, 0x1111, 1024)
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
                Some(h1),
                true,
                0x99,
            )
            .unwrap();
        eng.set_message_extra_handles(wake_m.port, mid, vec![h2]);
        let (cw, drained) = eng.cancel_message(client, mid).unwrap();
        assert_eq!(cw.waiter_token, Some(0x99));
        assert_eq!(drained, vec![h1, h2]);
    }

    #[test]
    fn async_pending_slots_reclaimed_on_cancel_and_disconnect() {
        let mut eng = Engine::new();
        let conn = eng.create_connection_port(0, 1024).unwrap();
        let (client, cmid, _) = eng
            .begin_connect(conn, 1, 2, vec![], None, 1, 0, 1024)
            .unwrap();
        let _ = eng.try_receive(conn).unwrap();
        let (srv, _) = eng
            .accept_connect(conn, cmid, true, 0, vec![], None, 0, 1024)
            .unwrap();
        let srv = srv.unwrap();
        let _ = eng.take_reply(cmid);
        eng.associate_iocp(client, Some((0x1111, 0x2222))).unwrap();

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
                None,
                true,
                0,
            )
            .unwrap();
        assert_eq!(eng.pending.len(), 1);
        let (w_cancel, _) = eng.cancel_message(client, m1).unwrap();
        assert_eq!(w_cancel, Wake::NONE);
        assert!(eng.pending.is_empty());

        // Async request active when server connection disconnects: pending slot
        // must be reclaimed and the client's IOCP must be woken.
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
                None,
                true,
                0,
            )
            .unwrap();
        assert_eq!(eng.pending.len(), 1);
        let wakes = eng.disconnect(conn);
        assert!(eng.pending.is_empty());
        assert!(
            wakes
                .iter()
                .any(|w| w.port == Some(client) && w.iocp == Some((0x1111, 0x2222)))
        );
        let _ = eng.remove_port(srv);
        let _ = eng.remove_port(client);
        let _ = eng.remove_port(conn);
    }
}
