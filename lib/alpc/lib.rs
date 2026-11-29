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

/// Optional handle transfer metadata attached to a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleTransfer {
    /// Raw kernel object pointer (referenced by sender until received or dropped).
    pub object_body: usize,
    pub object_type: u32,
    pub desired_access: u32,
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
    /// Port that originated this message (used for sender queries / reply routing).
    pub source_port: PortId,
    /// Reply target if this message expects a reply.
    pub expects_reply: bool,
    pub payload: Vec<u8>,
    pub view: Option<ViewTransfer>,
    pub handle: Option<HandleTransfer>,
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
}

/// Per-port state inside [`Engine`].
struct PortState {
    id: PortId,
    role: PortRole,
    flags: u32,
    max_message_len: usize,
    sequence_no: u32,
    disconnected: bool,
    /// Incoming messages queued for receivers on this port.
    inbox: VecDeque<Message>,
    /// Opaque IOCP association (kernel object pointer + completion key).
    iocp: Option<(usize, usize)>,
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
    /// Opaque kernel waiter token (e.g., address of stack `KEVENT` to signal).
    waiter_token: usize,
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
    /// Opaque waiter token (e.g. `KEVENT` pointer) of a resolved pending slot.
    pub waiter_token: Option<usize>,
}

impl Wake {
    const NONE: Self = Self {
        port: None,
        iocp: None,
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
        let id = self.alloc_port_id();
        self.ports.try_reserve(1).map_err(|_| AlpcError::NoMemory)?;
        self.ports.push(PortState {
            id,
            role: PortRole::Connection,
            flags,
            max_message_len: if max_message_len == 0 {
                65536
            } else {
                max_message_len
            },
            sequence_no: 0,
            disconnected: false,
            inbox: VecDeque::new(),
            iocp: None,
        });
        Ok(id)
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
        let (conn_max, conn_iocp) = {
            let c = self.port(conn_port).ok_or(AlpcError::InvalidPort)?;
            if c.disconnected || !matches!(c.role, PortRole::Connection) {
                return Err(AlpcError::Disconnected);
            }
            (c.max_message_len, c.iocp)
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
        self.ports.push(PortState {
            id: client_id,
            role: PortRole::ClientComm {
                conn: conn_port,
                peer_server: None,
            },
            flags,
            max_message_len: eff_max,
            sequence_no: 0,
            disconnected: false,
            inbox: VecDeque::new(),
            iocp: None,
        });

        self.pending
            .try_reserve(1)
            .map_err(|_| AlpcError::NoMemory)?;
        self.pending.push(PendingSlot {
            id: msg_id,
            waiter_port: client_id,
            responder_port: conn_port,
            is_connect: true,
            waiter_token,
            outcome: None,
        });

        let c = self.port_mut(conn_port).expect("validated above");
        c.sequence_no = c.sequence_no.wrapping_add(1);
        let seq = c.sequence_no;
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
            source_port: client_id,
            expects_reply: true,
            payload,
            view,
            handle: None,
        });

        Ok((
            client_id,
            msg_id,
            Wake {
                port: Some(conn_port),
                iocp: conn_iocp,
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

        if !accept {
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
            sequence_no: 0,
            disconnected: false,
            inbox: VecDeque::new(),
            iocp: None,
        });

        if let Some(cp) = self.port_mut(client_port) {
            cp.role = PortRole::ClientComm {
                conn: conn_port,
                peer_server: Some(server_comm),
            };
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
                waiter_token: Some(waiter_token),
            },
        ))
    }

    /// Pop the next queued message from `port_id`'s inbox (if any).
    pub fn try_receive(&mut self, port_id: PortId) -> Result<Option<Message>, AlpcError> {
        let p = self.port_mut(port_id).ok_or(AlpcError::InvalidPort)?;
        Ok(p.inbox.pop_front())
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
            source_port: sender_port,
            expects_reply: false,
            payload,
            view,
            handle,
        }));

        Ok(Wake {
            port: None,
            iocp: None,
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
        let (dest_port, port_context, max_len) = {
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
                    (conn, ctx, p.max_message_len)
                }
                PortRole::ServerComm { peer, .. } => (peer, 0, p.max_message_len),
                PortRole::Connection => return Err(AlpcError::InvalidPort),
            }
        };

        if payload.len() > max_len {
            return Err(AlpcError::MessageTooLong);
        }

        let dest_iocp = {
            let d = self.port(dest_port).ok_or(AlpcError::Disconnected)?;
            if d.disconnected {
                return Err(AlpcError::Disconnected);
            }
            d.iocp
        };

        let msg_id = self.alloc_msg_id();
        let eff_type = if (msg_type & 0xFF) != 0 {
            msg_type
        } else if expects_reply {
            LPC_REQUEST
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
                outcome: None,
            });
        }

        let d = self.port_mut(dest_port).expect("validated above");
        d.sequence_no = d.sequence_no.wrapping_add(1);
        let seq = d.sequence_no;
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
            source_port: sender_port,
            expects_reply,
            payload,
            view,
            handle,
        });

        Ok((
            msg_id,
            Wake {
                port: Some(dest_port),
                iocp: dest_iocp,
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

    /// Remove a pending slot on caller timeout (so late replies don't leak).
    pub fn abandon_pending(&mut self, msg_id: MessageId) -> Option<ReplyOutcome> {
        let idx = self.pending.iter().position(|s| s.id == msg_id)?;
        let slot = self.pending.swap_remove(idx);
        slot.outcome
    }

    /// Cancel an in-flight message (`NtAlpcCancelMessage`). Removes it from any
    /// inbox if not yet dequeued and wakes any waiting sender with `Canceled`.
    pub fn cancel_message(&mut self, msg_id: MessageId) -> Result<Wake, AlpcError> {
        for p in &mut self.ports {
            if let Some(pos) = p.inbox.iter().position(|m| m.id == msg_id) {
                p.inbox.remove(pos);
                break;
            }
        }
        if let Some(slot) = self
            .pending
            .iter_mut()
            .find(|s| s.id == msg_id && s.outcome.is_none())
        {
            slot.outcome = Some(ReplyOutcome::Canceled);
            return Ok(Wake {
                port: None,
                iocp: None,
                waiter_token: Some(slot.waiter_token),
            });
        }
        Ok(Wake::NONE)
    }

    /// Disconnect a port (`NtAlpcDisconnectPort` or handle teardown).
    ///
    /// Fails any pending waiters whose responder is this port, and notifies the
    /// server's connection port with `LPC_PORT_CLOSED` when a `ClientComm`
    /// disconnects.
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

        // Wake all waiters waiting on replies from `port_id` (or its peer).
        for slot in &mut self.pending {
            if slot.outcome.is_none()
                && (slot.responder_port == port_id || slot.waiter_port == port_id)
            {
                slot.outcome = Some(ReplyOutcome::Disconnected);
                wakes.push(Wake {
                    port: None,
                    iocp: None,
                    waiter_token: Some(slot.waiter_token),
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
                if let Some(sp) = peer_server.and_then(|id| self.port_mut(id)) {
                    sp.disconnected = true;
                }
                let msg_id = self.alloc_msg_id();
                if let Some(c) = self.port_mut(conn)
                    && !c.disconnected
                {
                    c.sequence_no = c.sequence_no.wrapping_add(1);
                    let seq = c.sequence_no;
                    let iocp = c.iocp;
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
                        source_port: port_id,
                        expects_reply: false,
                        payload: Vec::new(),
                        view: None,
                        handle: None,
                    });
                    wakes.push(Wake {
                        port: Some(conn),
                        iocp,
                        waiter_token: None,
                    });
                }
            }
            PortRole::ServerComm { peer, .. } => {
                if let Some(cp) = self.port_mut(peer) {
                    cp.disconnected = true;
                }
            }
            PortRole::Connection => {
                // Mark all child comm ports disconnected as well.
                let mut child_peers = Vec::new();
                for p in &mut self.ports {
                    match p.role {
                        PortRole::ClientComm { conn, .. } | PortRole::ServerComm { conn, .. }
                            if conn == port_id =>
                        {
                            p.disconnected = true;
                            child_peers.push(p.id);
                        }
                        _ => {}
                    }
                }
                for slot in &mut self.pending {
                    if slot.outcome.is_none() && child_peers.contains(&slot.waiter_port) {
                        slot.outcome = Some(ReplyOutcome::Disconnected);
                        wakes.push(Wake {
                            port: None,
                            iocp: None,
                            waiter_token: Some(slot.waiter_token),
                        });
                    }
                }
            }
        }
        wakes
    }

    /// Permanently remove `port_id` from the engine (on object delete).
    pub fn remove_port(&mut self, port_id: PortId) -> Vec<Wake> {
        let wakes = self.disconnect(port_id);
        self.ports.retain(|p| p.id != port_id);
        if self.ports.is_empty() {
            self.ports.shrink_to_fit();
        }
        wakes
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

        // Client disconnects -> server gets LPC_PORT_CLOSED with PortContext = 0xCAFE.
        let wakes = eng.disconnect(client);
        assert_eq!(wakes.len(), 1);
        assert_eq!(wakes[0].port, Some(conn));
        let closed = eng.try_receive(conn).unwrap().unwrap();
        assert_eq!(closed.msg_type, LPC_PORT_CLOSED);
        assert_eq!(closed.port_context, 0xCAFE);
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
        let w = eng.cancel_message(m1).unwrap();
        assert_eq!(w.waiter_token, Some(0x20));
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
}
