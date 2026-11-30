# ALPC (`alpc`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`alpc` implements Windows 10's Advanced Local Procedure Call (ALPC) and legacy LPC IPC subsystem (`ALPC_PORT_TYPE`, `\ObjectTypes\ALPC Port`), providing all 23 `NtAlpc*` and 6 legacy `Nt*Port` system calls plus the 15 `ZwAlpc*` kernel exports used by `smss.exe` (`\SmApiPort`), `csrss.exe` (`\Sessions\<n>\Windows\ApiPort`), `winlogon.exe`, `fontdrvhost.exe`, and `msrpc.sys`.

- **Pure logic (`lib/alpc/lib.rs`):** lock-free `Engine` state machine modeling connection ports, 1:1 server/client communication port pairs, `MessageId` reply slots, cancellation, and disconnect signaling.
- **Kernel glue (`kernel/alpc/mod.rs`):** `ALPC_PORT_TYPE` objects, per-port wait events, IOCP binding (`AlpcAssociateCompletionPortInformation` for `ntdll!TpAllocAlpcCompletion`), shared section-view transfers, handle duplication across processes, and security-context capture.

---

## Architecture & Flows

### Connection Handshake & Synchronous / IOCP Message Flow

```mermaid
sequenceDiagram
    participant C as Client Process (e.g., kernel32 / wininit)
    participant A as ALPC Engine (kernel/alpc + lib/alpc)
    participant S as Server Process (e.g., smss / csrss)

    S->>A: NtAlpcCreatePort(\Sessions\0\Windows\ApiPort) -> Connection Port
    Note over S,A: Optional: bind Connection Port to IOCP via AlpcAssociateCompletionPortInformation
    C->>A: NtAlpcConnectPortEx(port name, connect msg)
    A->>S: Deliver LPC_CONNECTION_REQUEST (via NtAlpcSendWaitReceivePort or IOCP)
    S->>A: NtAlpcAcceptConnectPort(port_context, reply) -> ServerComm Port
    A-->>C: Wake client -> return ClientComm Port + reply payload
    C->>A: NtAlpcSendWaitReceivePort(ClientComm, LPC_REQUEST, [views/handles])
    A->>S: Route to Connection Port queue / IOCP (tagged with server port_context)
    S->>A: NtAlpcSendWaitReceivePort(ServerComm, LPC_REPLY, MessageId)
    A-->>C: Resolve reply slot -> wake client with reply + mapped views/handles
```

---

## Key Design Decisions & Invariants

- **Three port roles (`lib/alpc/lib.rs`):**
  1. `Connection` port — named or unnamed listener that receives both `LPC_CONNECTION_REQUEST` and subsequent requests from all accepted `ClientComm` peers.
  2. `ServerComm` port — created by `NtAlpcAcceptConnectPort`, paired 1:1 with a `ClientComm` port and carrying the server's opaque `port_context`.
  3. `ClientComm` port — created by `NtAlpcConnectPort{,Ex}` / `NtConnectPort`; closing either end enqueues `LPC_PORT_CLOSED` and wakes any blocked synchronous waiter.
- **Synchronous reply vs. threadpool IOCP delivery:** Every sent request allocates a monotonic `MessageId` and reply slot. Servers either pull messages via `NtAlpcSendWaitReceivePort` or associate a port with an I/O Completion Port (`kernel/io/completion.rs`) so `ntdll` threadpools (`TpAllocAlpcCompletion`) dispatch incoming messages asynchronously.
- **Out-of-band transfers (`ALPC_MESSAGE_ATTRIBUTES`):**
  - **Data views (`NtAlpcCreatePortSection`, `NtAlpcCreateSectionView`):** Maps shared section views (up to 64 MiB per ALPC section) between sender and receiver address spaces (`mm::view`) so large CSR/RPC payloads avoid inline copying (inline payloads cap at 64 KiB).
  - **Handle passing (`ALPC_MESSAGE_HANDLE_ATTRIBUTE`):** Duplicates handles safely across sender and receiver handle tables on delivery.
  - **Security contexts:** Captures client `SECURITY_QUALITY_OF_SERVICE` and supports `NtAlpcImpersonateClientOfPort` / `NtAlpcQueryInformation` (`AlpcBasicInformation`, `AlpcClientSidInformation`, etc.).
- **Clean cancellation & teardown:** `NtAlpcCancelMessage` resolves pending reply slots cleanly; deleting a port object cancels pending waits, unlinks views, and notifies peers without holding `ALPC_LOCK` across waits or IOCP posts.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Inline message & section limits | Inline payloads capped at 64 KiB; ALPC port sections capped at 64 MiB. |
| Resource-reserve & indirect-handle exotic attributes | Rare optional ALPC message attributes unused by `smss`/`csrss`/`msrpc` are not implemented. |
| Impersonation container/AppContainer tokens | Uses NK's token impersonation model ([security.md](security.md)); no AppContainer isolation. |

---

## Pointers

- Pure logic: `lib/alpc/lib.rs`, `lib/ntabi/alpc.rs`
- Kernel implementation: `kernel/alpc/mod.rs`
