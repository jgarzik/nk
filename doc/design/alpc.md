# ALPC (`alpc`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`alpc` implements Windows 10's Advanced Local Procedure Call (ALPC) and legacy LPC IPC subsystem (`ALPC_PORT_TYPE`, `\ObjectTypes\ALPC Port`), providing the `NtAlpc*` and legacy `Nt*Port` system calls and the `ZwAlpc*` kernel exports used by `smss.exe` (`\SmApiPort`), `csrss.exe` (`\Sessions\<n>\Windows\ApiPort`), `winlogon.exe`, `fontdrvhost.exe`, and `msrpc.sys`.

- **Pure logic (`lib/alpc/lib.rs`):** generic `Engine<P, S, W, H, I, C>` state machine modeling connection ports, 1:1 server/client communication port pairs, `MessageId` reply slots, cancellation, and disconnect signaling. The kernel instantiates `Engine` with typed `ObRef` / `object::Weak` handles (`PortMeta`, `Sender`, `Waiter`, `Handle`, `Iocp`, `Callback`) so object lifetimes and cross-process transfers are enforced by the type system without `usize` pointer reconstruction.
- **Kernel glue (`kernel/alpc/mod.rs`):** `ALPC_PORT_TYPE` objects, what a receive and a wait on a port's handle wait on, IOCP binding (`AlpcAssociateCompletionPortInformation` for `ntdll!TpAllocAlpcCompletion`), shared section-view transfers, handle duplication across processes, and security-context capture.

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
  1. `Connection` port — named or unnamed listener that receives both `LPC_CONNECTION_REQUEST` and subsequent requests from all accepted `ClientComm` peers. A message sent on the connection port's own handle is queued on that same port, from user mode and kernel mode alike, as Windows 10 was measured to do: a server posts to its own port to hand work to the threads that receive on it.
  2. `ServerComm` port — created by `NtAlpcAcceptConnectPort`, paired 1:1 with a `ClientComm` port and carrying the server's opaque `port_context`.
  3. `ClientComm` port — created by `NtAlpcConnectPort{,Ex}` / `NtConnectPort`; closing either end enqueues `LPC_PORT_CLOSED` and wakes any blocked synchronous waiter.
- **What counts as a reply:** Outside LPC mode, a message that carries a `MessageId` and `ALPC_MSGFLG_RELEASE_MESSAGE` is the reply to that message. RPC servers reply this way, on their connection port. If the requester has stopped waiting because it timed out, the reply succeeds and NK drops it; Windows 10 was measured to fail such a reply with `STATUS_REQUEST_CANCELED`. Where NK's choice of what a send is differs from Windows' is in `doc/BUGS.md`. If the requester's port is disconnected, the reply fails with `STATUS_PORT_DISCONNECTED`.
- **Kernel-mode messages and connections:** Connection requests from kernel mode (`ZwAlpcConnectPort{,Ex}`, `ZwConnectPort`) and messages sent from kernel mode (`ZwAlpcSendWaitReceivePort`) carry `LPC_KERNELMODE_MESSAGE` (`0x8000`) in `PORT_MESSAGE.Type` (`Engine::mark_kernel_mode`). Windows servers inspect that bit to distinguish kernel-mode callers (`win32kbase.sys`) from user processes (`CoreMessaging.dll` registrar, `dwm.exe` composition channels); `NtListenPort` and `NtAlpcAcceptConnectPort` mask to the low byte.
- **Who types a message:** the kernel. What a user-mode sender writes in `PORT_MESSAGE.Type` helps choose the kind of send and is not handed to the receiver: the receiver gets `LPC_REQUEST` or `LPC_DATAGRAM` as the message was sent (`nk_alpc::user_message_type`), `LPC_REPLY` for a reply, and the kinds only the kernel sends (`LPC_PORT_CLOSED`, `LPC_CONNECTION_REQUEST` and the rest) from the kernel alone. Of the high byte a user-mode sender keeps `LPC_NO_IMPERSONATE` and the low four bits, which Windows 10 was measured to hand on, and `LPC_CONTINUATION_REQUIRED` on a request; `LPC_KERNELMODE_MESSAGE` is never the sender's, because servers trust a message so marked as a driver's. A kernel-mode sender's `Type` is kept as written, with `LPC_KERNELMODE_MESSAGE` set.
- **How a client checks its server:** `NtAlpcConnectPort`'s `RequiredServerSid` has to be the user of the token of the process that made the connection port; a group of that token, its owner, or the owner in the port's descriptor does not do. `NtAlpcConnectPortEx`'s `ServerSecurityRequirements` is a descriptor whose DACL has to grant that token `PORT_CONNECT` (`alpc::server_meets`): groups and deny entries count as in any access check, a descriptor without a DACL is met by every server and one with an empty DACL by none, the descriptor's owner gives nothing, and generic rights in its entries are read as an ALPC port's. All of it is Windows 10 as measured, with a server that is an ordinary process at high integrity. A check that fails returns `STATUS_SERVER_SID_MISMATCH` and, under `trace=miss`, names the port, the server and what was required.
- **A port is disconnected when its last handle closes:** `ALPC_PORT_TYPE` has a close procedure, and the close of a port's last handle does what the engine's `disconnect` does; the delete procedure only removes what is left. The two differ because a client waiting for a connection or a reply holds a reference to the port it waits on: were the port disconnected only when its last reference went, a server that exited would leave its clients waiting for ever. The waiting client returns `STATUS_MESSAGE_LOST`, which is what Windows 10 was measured to return when the server closes its connection port or its end of the connection with a connection request or a synchronous request unanswered, received or not; the name of a connection port goes with its last handle, so a later connect finds no such name.
- **What a wait on a port's handle waits on:** the first field of the port's body, as Windows 10 was measured to behave. A connection port or a client's port made with `ALPC_PORFLG_WAITABLE_PORT` has a semaphore there, released once for each message queued to the port: a satisfied wait, or a wait completion packet that fires, takes one count, and receiving a message takes none. Every other port, a server's communication port among them whatever its flags, has an event that is always set. The engine counts the messages queued to each port (`Engine::arrivals`) and the kernel releases the semaphore by what the count grew. A receive waits on an event of the port's own, set while the queue holds a message.
- **Synchronous reply vs. threadpool IOCP delivery:** Every sent request allocates a monotonic `MessageId` and reply slot. Servers either pull messages via `NtAlpcSendWaitReceivePort` or associate a port with an I/O Completion Port (`kernel/io/completion.rs`) so `ntdll` threadpools (`TpAllocAlpcCompletion`) dispatch incoming messages asynchronously. A port has one completion port for life: `NtAlpcSetInformation` refuses a second with `STATUS_PORT_ALREADY_SET`, and the association posts one packet for each message already queued. A port that announces its messages, by a completion port of its own or by being waitable, is not waited on by a receive: one that finds its queue empty fails with `STATUS_UNSUCCESSFUL` whatever its time limit, as Windows 10 was measured to do, so a pool thread can receive until the port is empty and go back to its pool. A kernel port with a registered callback object (`AlpcRegisterCallbackInformation`) likewise does not wait when empty and returns `STATUS_TIMEOUT` immediately (`CoreMessagingK::ServerPorts::DrainPort`). Any other port waits.
- **Out-of-band transfers (`ALPC_MESSAGE_ATTRIBUTES`):**
  - **Data views (`NtAlpcCreatePortSection`, `NtAlpcCreateSectionView`):** Maps shared section views (up to 64 MiB per ALPC section) between sender and receiver address spaces (`memory::view`) so large CSR/RPC payloads avoid inline copying (inline payloads cap at 64 KiB).
  - **Handle passing (`ALPC_MESSAGE_HANDLE_ATTRIBUTE`):** Duplicates handles safely across sender and receiver handle tables on delivery.
  - **Security contexts & per-message sender tokens:** Captures client `SECURITY_QUALITY_OF_SERVICE` and stores authenticated per-message sender metadata + snapshotted sender tokens in a dedicated `DELIVERED_SENDERS` map (cleaned on reply, cancel, or port delete — never evicting live pending requests on a fixed global cap) for `NtAlpcImpersonateClientOfPort`, `NtAlpcOpenSender{Process,Thread}`, and `NtAlpcQueryInformationMessage`.
- **Clean cancellation, fault rollback & teardown:** `NtAlpcCancelMessage` enforces port ownership (only the sender, receiver, or receiver's server group may cancel a `MessageId`) and resolves pending reply slots cleanly. Copy-out faults in `NtAlpcSendWaitReceivePort`, `NtAlpcCreateSectionView`, `NtAlpcCreateResourceReserve`, and `NtAlpcCreateSecurityContext` roll back mapped views, duplicated handles, reserves, and security contexts before returning `STATUS_ACCESS_VIOLATION`. Deleting a port cancels pending waits, unlinks views, purges sender records, and notifies peers without holding `STATE` across waits or IOCP posts; `ReadyWake` is a `#[must_use]` `Drop` guard that signals waiters, ports, and IOCP queues before invoking driver callbacks so an SEH unwind cannot lose a wakeup.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Inline message & section limits | Inline payloads capped at 64 KiB; ALPC port sections capped at 64 MiB. |
| Resource-reserve & indirect-handle exotic attributes | Rare optional ALPC message attributes unused by `smss`/`csrss`/`msrpc` are not implemented. |

---

## Pointers

- Pure logic: `lib/alpc/lib.rs`, `lib/ntabi/alpc.rs`
- Kernel implementation: `kernel/alpc/mod.rs`
