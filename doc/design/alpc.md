# ALPC (`alpc`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`alpc` implements Windows 10's Advanced Local Procedure Call (ALPC) and
legacy LPC IPC subsystem (`ALPC_PORT_TYPE`), providing `NtAlpc*`, legacy
`Nt*Port`, and `ZwAlpc*` used by `smss.exe`, `csrss.exe`, `winlogon.exe`,
`fontdrvhost.exe`, and `msrpc.sys`. The generic port/message state machine
(`Engine`) lives in `lib/alpc/`; object integration, IOCP binding, shared
section views, handle duplication, and security-context capture live in
`kernel/alpc/`.

## Architecture and flows

### Connection handshake and message flow

```text
Server (smss / csrss)                      Client (kernel32 / wininit)
  1. NtAlpcCreatePort(\...\ApiPort)
     [optional: associate IOCP]
  2. Receive LPC_CONNECTION_REQUEST   <--- NtAlpcConnectPortEx(name, msg)
  3. NtAlpcAcceptConnectPort          ---> Wake client + ClientComm + reply
       -> ServerComm port
  4. Receive via queue or IOCP        <--- NtAlpcSendWaitReceivePort(ClientComm,
     (tagged with port_context)              LPC_REQUEST, [views/handles])
  5. NtAlpcSendWaitReceivePort        ---> Resolve MessageId reply slot -> wake
     (ServerComm, LPC_REPLY, MsgId)          client + mapped views/handles
```

## Design decisions and invariants

- **Three port roles:**
  1. `Connection` — listener receiving `LPC_CONNECTION_REQUEST` and requests
     from all accepted `ClientComm` peers; messages sent on a connection
     port's own handle queue onto itself.
  2. `ServerComm` — created by `NtAlpcAcceptConnectPort`, paired 1:1 with a
     `ClientComm` port and carrying the server's `port_context`.
  3. `ClientComm` — created by connect; closing either end enqueues
     `LPC_PORT_CLOSED` and wakes synchronous waiters.
- **Message classification, ownership, and typing:** Every send is classified
  by two rules matching Windows 10:
  1. `MessageId != 0` operates on a message the caller currently holds: with
     `ALPC_MSGFLG_RELEASE_MESSAGE` (or `ALPC_MSGFLG_REPLY_MESSAGE`) it sends
     the final `LPC_REPLY` (`0x0002`, preserving sender's `0x4F00` bits and
     the request's kernel-assigned `CallbackId`) and consumes ownership;
     without it, the message continues to the peer (`0x2001` on ALPC,
     `0x0001` on legacy LPC) and transfers ownership so the original holder's
     later release fails with `STATUS_ACCESS_DENIED`. Unknown or datagram IDs
     fail with `STATUS_INVALID_MESSAGE`; accepted-connect or foreign-port IDs
     with `STATUS_ACCESS_DENIED`; canceled/abandoned IDs with
     `STATUS_REQUEST_CANCELED` (first release consumes the tombstone so a
     second fails with `STATUS_INVALID_MESSAGE`).
  2. `MessageId == 0` sends a datagram (`0x0003`) when
     `ALPC_MSGFLG_RELEASE_MESSAGE` is set, and a request otherwise
     (`0x2001`/`0x200a` on `NtAlpcCreatePort` ports, `0x0001`/`0x000a` on
     `NtCreatePort` ports). A new send on an ALPC `ServerComm` requires
     `ALPC_PORFLG_ALLOW_LPC_REQUESTS` on the client port, and the client's
     release arrives at the server's `Connection` port. Asynchronous sends
     leave `PORT_MESSAGE` untouched and populate `ALPC_CONTEXT_ATTR` (with
     `PortContext`, caller `MessageContext`, `Sequence`, `MessageId`, and
     kernel-assigned `CallbackId`) only when `ALPC_MESSAGE_CONTEXT_ATTRIBUTE`
     is valid.
- **Port notices and cancellation:** `LPC_PORT_CLOSED` carries the closing
  endpoint's 8-byte process creation time, zero `ClientId`, and (when
  delivered to `Connection`) the `ServerComm` context.
  An unreceived request whose requester times out, closes, or cancels turns
  into `LPC_CANCELED` (`0x000c`) in place with 0 data bytes and preserved
  `MessageId`/`CallbackId`/`ClientId`. `NtRegisterThreadTerminatePort` queues
  `LPC_CLIENT_DIED` (`0x0006`) carrying the exiting thread's 8-byte creation
  time on thread exit. `NtAlpcCancelMessage` validates flags (`0xF`), returns
  `STATUS_MESSAGE_NOT_FOUND` for id 0, `STATUS_INVALID_MESSAGE` for unknown
  ids, `STATUS_REQUEST_CANCELED` on a second cancel of an already-canceled
  request, `STATUS_ACCESS_DENIED` for unrelated ports,
  `STATUS_MESSAGE_RETRIEVED` when a sender cancels a held request, and
  `STATUS_PENDING` + `LPC_CANCELED` when a receiver cancels a held request.
- **Server identity checks:** `NtAlpcConnectPort`'s `RequiredServerSid`
  matches the server process token's user SID; `NtAlpcConnectPortEx`'s
  `ServerSecurityRequirements` evaluates its DACL, Mandatory Integrity Control
  label (`NO_READ_UP` blocks `PORT_CONNECT`, while `NO_WRITE_UP`/`NO_EXECUTE_UP`
  permit it), and AppContainer dual-pass rules for `PORT_CONNECT` against the
  server process token (returning `STATUS_SERVER_SID_MISMATCH` on failure).
- **Legacy LPC layering:** The legacy LPC port, connect, listen/accept,
  request/reply, impersonation, and query services share the ALPC `Engine`
  with `PortKind::Lpc`. `NtConnectPort` / `NtAcceptConnectPort` exchange
  bidirectional `PORT_VIEW` / `REMOTE_PORT_VIEW` section mappings before
  waking the connecting client, an unanswered server close fails
  `NtConnectPort` with `STATUS_PORT_CONNECTION_REFUSED`, and legacy
  `NtImpersonateClientOfPort` rejects datagrams (`expects_reply == false`)
  with `STATUS_REPLY_MESSAGE_MISMATCH`.
- **Disconnect vs. last-handle close:** `NtAlpcDisconnectPort` only marks the
  port disconnected (future sends and connects fail with
  `STATUS_PORT_DISCONNECTED`, a second call returns `STATUS_PORT_DISCONNECTED`,
  and receives continue to wait like an ordinary port). Full teardown runs in
  `ALPC_PORT_TYPE`'s close procedure when the last handle closes: blocked
  receivers wake with `STATUS_PORT_CLOSED`, unanswered sync waits fail with
  `STATUS_MESSAGE_LOST`, unanswered async connects receive `LPC_CANCELED`,
  and closing either `ClientComm` or `ServerComm` while its peer is still open
  queues the 8-byte `LPC_PORT_CLOSED` notice to the surviving peer (when
  `ServerComm` closes first, the client's later close queues nothing on
  `Connection`). `ClientComm` tracks `Connecting` (sends fail with
  `STATUS_LPC_REQUESTS_NOT_ALLOWED`), `Connected`, and `Refused` (send and
  receive fail with `STATUS_PORT_CONNECTION_REFUSED` with nothing queued).
- **Handle waits vs. receives:** A wait on a port handle waits on the first
  field of the port body: a semaphore (incremented per arrival) for waitable
  connection/client ports, or an always-signaled event for other ports.
  Receives wait on the port's queue event unless the port announces messages
  via IOCP, `ALPC_PORFLG_WAITABLE_PORT` (`STATUS_UNSUCCESSFUL` when empty),
  or a kernel callback (`STATUS_TIMEOUT` when empty). A port binds at most one
  IOCP for life (`STATUS_PORT_ALREADY_SET` on a second).
- **Completion lists and port information:** A port with an associated IOCP can
  register a page-aligned user buffer (`>= 0x5000` bytes) via
  `NtAlpcSetInformation` class 6. The kernel pins the buffer's physical frames
  (`PinnedUserPages`) outside `STATE` and initializes the Windows 10
  `_ALPC_COMPLETION_LIST_HEADER` (384 bytes), 2048-entry `List` ring (`0x1000`),
  and 64-byte-chunk `Bitmap` (`0x3000`). On message arrival, `ReadyWake` drains
  eligible messages directly into the pinned ring via the pure
  `lib::alpc::completion_list` protocol (writing `PORT_MESSAGE` at
  `0x4000 + off` and `ALPC_MESSAGE_ATTRIBUTES` at `align8(TotalLength)`),
  records `DELIVERED_SENDERS` before posting IOCP packets with
  `ApcContext = -1` (`ALPC_COMPLETION_LIST_PACKET`), and falls back to the
  port inbox when in rundown (class 10), full, or carrying cross-process
  views/handles. Class 7 unregisters and drops pinned frames outside `STATE`;
  class 8 updates concurrency count; class 1 updates port attributes (exact
  72 bytes); class 5 accepts 16-byte message-zone input; classes 0 and 11 fail
  with `STATUS_INVALID_PARAMETER`. `NtAlpcQueryInformation` reports
  `Flags |= 0x20000` on `Connection` ports (class 0), server `(SessionId,
  ProcessId)` across all three port roles (class 12), and rejects class 11
  with `STATUS_INVALID_PARAMETER`.
- **Out-of-band transfers and sender metadata:** Supports shared section views
  (up to 64 MiB per ALPC section; active `(view_base, owner_pid)` pairs are
  tracked per port so `NtAlpcDeleteSectionView` rejects null, unknown, or
  non-ALPC bases with `STATUS_INVALID_ADDRESS`), cross-process handle
  duplication, and per-message authenticated sender metadata/tokens stored in
  `DELIVERED_SENDERS` (cleaned on reply, cancel, or port delete). Receive
  attributes populate `ALPC_TOKEN_ATTR` (`TokenId`, `AuthenticationId`,
  `ModifiedId`) when the sender attached `ALPC_MESSAGE_SECURITY_ATTRIBUTE`;
  `NtAlpcQueryInformationMessage` reports the token's live `ModifiedId` and
  distinguishes unknown (`STATUS_INVALID_MESSAGE`) from foreign-port
  (`STATUS_ACCESS_DENIED`) messages; `NtAlpcImpersonateClientOfPort` requires
  either `ALPC_MESSAGE_SECURITY_ATTRIBUTE` on the message,
  `ALPC_PORFLG_ALLOW_IMPERSONATION` on the ALPC connection port (for the
  connection handle) or paired client port (for `ServerComm`), or a legacy
  `NtCreatePort`; and `NtAlpcOpenSender{Process,Thread}` validate and honor
  `OBJECT_ATTRIBUTES`.
- **Attribute, length, and resource validation:** Explicit
  `ALPC_PORT_ATTRIBUTES` require `MaxMessageLength` in `0x28..=0xFFFF` and
  forbid `ALPC_PORFLG_SYSTEM_PROCESS` from user mode; `PORT_MESSAGE` headers
  require `TotalLength == DataLength + 40` on ALPC ports (when
  `DataInfoOffset == 0`) and `TotalLength >= DataLength + 40` on legacy LPC
  ports; service flag masks and delete calls return Windows 10 statuses
  (`STATUS_INVALID_HANDLE` for unknown/deleted section, security-context, or
  formerly allocated reserve IDs; `STATUS_INVALID_PARAMETER` for never-valid
  reserve IDs or bad flags).
- **Cancellation, rollback, and teardown:** `NtAlpcCancelMessage` enforces
  port ownership; copy-out faults roll back mapped views, duplicated handles,
  reserves, and security contexts before returning `STATUS_ACCESS_VIOLATION`.
  Port teardown drops `STATE` before signaling waiters, IOCPs, or driver
  callbacks, guarded by `#[must_use]` `ReadyWake` across SEH unwinds.
- **Hard-error ports:** `NtSetDefaultHardErrorPort` (SeTcbPrivilege) takes
  one port per boot, and `ProcessExceptionPort` (SeTcbPrivilege) gives a
  process one of its own, which its children do not inherit. A hard error is
  an `LPC_ERROR_EVENT` request queued on the port itself. A reply returns its
  `Response`; a port closed or a message canceled while the raiser waits is
  `STATUS_LPC_REPLY_LOST`, and a port closed before that
  `STATUS_PORT_DISCONNECTED`. An exception port also receives
  `LPC_CLIENT_DIED` for each of the process's threads that ends and
  `LPC_UNREGISTER_PROCESS` when another port replaces it.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Payload and section caps | Inline payloads cap at 64 KiB; ALPC port sections cap at 64 MiB. |
| Rarely used message attributes | Exotic optional attributes unused by `smss`/`csrss`/`msrpc` are unimplemented; measured ALPC behavioral gaps live in [BUGS.md](../BUGS.md). |
