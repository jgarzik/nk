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
- **Reply and message typing:** Outside LPC mode, a send with a `MessageId`
  and `ALPC_MSGFLG_RELEASE_MESSAGE` is a reply (known semantic gaps vs.
  Windows 10 are tracked in [BUGS.md](../BUGS.md)). Kernel-mode sends and
  connects set `LPC_KERNELMODE_MESSAGE` (`0x8000`); user-mode senders never
  choose `LPC_KERNELMODE_MESSAGE` or kernel-only message types — the kernel
  assigns `LPC_REQUEST`/`LPC_DATAGRAM`/`LPC_REPLY` while preserving only the
  flags Windows 10 passes through.
- **Server identity checks:** `NtAlpcConnectPort`'s `RequiredServerSid`
  matches the server process token's user SID; `NtAlpcConnectPortEx`'s
  `ServerSecurityRequirements` evaluates its DACL for `PORT_CONNECT` against
  the server process token (returning `STATUS_SERVER_SID_MISMATCH` on
  failure).
- **Disconnect vs. last-handle close:** `NtAlpcDisconnectPort` only marks the
  port disconnected (future sends and connects fail with
  `STATUS_PORT_DISCONNECTED`, a second call returns `STATUS_PORT_DISCONNECTED`,
  and receives continue to wait like an ordinary port). Full teardown runs in
  `ALPC_PORT_TYPE`'s close procedure when the last handle closes: blocked
  receivers wake with `STATUS_PORT_CLOSED`, unanswered sync waits fail with
  `STATUS_MESSAGE_LOST`, unanswered async connects receive `LPC_CANCELED`,
  and a closing `ClientComm` queues `LPC_PORT_CLOSED` only if its `ServerComm`
  is still open. `ClientComm` tracks `Connecting` (sends fail with
  `STATUS_LPC_REQUESTS_NOT_ALLOWED`), `Connected`, and `Refused` (send and
  receive fail with `STATUS_PORT_CONNECTION_REFUSED` with nothing queued).
- **Handle waits vs. receives:** A wait on a port handle waits on the first
  field of the port body: a semaphore (incremented per arrival) for waitable
  connection/client ports, or an always-signaled event for other ports.
  Receives wait on the port's queue event unless the port announces messages
  via IOCP, `ALPC_PORFLG_WAITABLE_PORT` (`STATUS_UNSUCCESSFUL` when empty),
  or a kernel callback (`STATUS_TIMEOUT` when empty). A port binds at most one
  IOCP for life (`STATUS_PORT_ALREADY_SET` on a second).
- **Out-of-band transfers:** Supports shared section views (up to 64 MiB per
  ALPC section; inline messages cap at 64 KiB), cross-process handle
  duplication, and per-message authenticated sender metadata/tokens stored in
  `DELIVERED_SENDERS` (cleaned on reply, cancel, or port delete) for client
  impersonation and sender-process/thread opens.
- **Cancellation, rollback, and teardown:** `NtAlpcCancelMessage` enforces
  port ownership; copy-out faults roll back mapped views, duplicated handles,
  reserves, and security contexts before returning `STATUS_ACCESS_VIOLATION`.
  Port teardown drops `STATE` before signaling waiters, IOCPs, or driver
  callbacks, guarded by `#[must_use]` `ReadyWake` across SEH unwinds.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Payload and section caps | Inline payloads cap at 64 KiB; ALPC port sections cap at 64 MiB. |
| Rarely used message attributes | Exotic optional attributes unused by `smss`/`csrss`/`msrpc` are unimplemented; measured ALPC behavioral gaps live in [BUGS.md](../BUGS.md). |
