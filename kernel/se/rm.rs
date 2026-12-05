//! Security Reference Monitor (RM) Phase 1 initialization, `\SeRmCommandPort`
//! server thread, `\SeLsaCommandPort` client connection, and logon-session
//! tracking (`\SECURITY`, `\SECURITY\LSA_AUTHENTICATION_INITIALIZED`).
//!
//! On Windows, `ntoskrnl` creates the `\SECURITY` directory, the
//! `\SECURITY\LSA_AUTHENTICATION_INITIALIZED` notification event, and the
//! `\SeRmCommandPort` LPC server port before user mode starts. When
//! `lsass.exe` boots, it opens `\SECURITY\LSA_AUTHENTICATION_INITIALIZED`,
//! connects to `\SeRmCommandPort`, creates `\SeLsaCommandPort`, and exchanges
//! RM<->LSA initialization and logon-session commands over the paired ports.

use crate::alpc;
use crate::ex::rundown;
use crate::ke::seh::{self, Guard};
use crate::ke::{Rank, SpinLock};
use crate::ob::{self, handle, object};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_ntabi::alpc::PORT_MESSAGE;
use nk_ntabi::ex::EX_RUNDOWN_REF;
use nk_ntabi::ob::{OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, OBJ_PERMANENT};
use nk_ntabi::se::LUID;
use nk_ntabi::status::*;

/// Maximum total `PORT_MESSAGE` + payload bytes for `\SeRmCommandPort`
/// (`PORT_MAXIMUM_MESSAGE_LENGTH` on 64-bit Windows).
const RM_MAX_MESSAGE_LENGTH: usize = 512;

/// Size of the inline payload buffer following [`PORT_MESSAGE`] on RM ports.
const RM_BUF_PAYLOAD: usize = RM_MAX_MESSAGE_LENGTH - size_of::<PORT_MESSAGE>();

/// Stack-allocated LPC message buffer (`PORT_MESSAGE` header + payload).
#[repr(C)]
struct RmMessage {
    header: PORT_MESSAGE,
    payload: [u8; RM_BUF_PAYLOAD],
}

const _: () = assert!(
    size_of::<RmMessage>() == RM_MAX_MESSAGE_LENGTH,
    "RmMessage must match RM_MAX_MESSAGE_LENGTH passed to ZwCreatePort"
);

impl RmMessage {
    const fn zeroed() -> Self {
        Self {
            header: PORT_MESSAGE {
                DataLength: 0,
                TotalLength: 0,
                Type: 0,
                DataInfoOffset: 0,
                ClientId: nk_ntabi::user::CLIENT_ID {
                    UniqueProcess: core::ptr::null_mut(),
                    UniqueThread: core::ptr::null_mut(),
                },
                MessageId: 0,
                _pad: 0,
                ClientViewSizeOrCallbackId: 0,
            },
            payload: [0u8; RM_BUF_PAYLOAD],
        }
    }
}

/// Packed 64-bit logon-session [`LUID`] key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LuidKey(u64);

/// Active logon session tracked by the Security Reference Monitor.
#[derive(Debug, Clone)]
pub struct LogonSession {
    pub ref_count: u32,
    pub notify_on_terminate: bool,
}

/// One registered logon-session termination callback guarded by per-slot
/// rundown protection so callbacks execute with zero kernel locks held while
/// `SeUnregisterLogonSessionTerminatedRoutineEx` drains in-flight callers.
struct RmCallbackSlot {
    callback: usize,
    context: usize,
    rundown: UnsafeCell<EX_RUNDOWN_REF>,
}

// SAFETY: `callback`/`context` are immutable after construction and `rundown`
// is coordinated atomically via `ex::rundown`.
unsafe impl Sync for RmCallbackSlot {}

impl RmCallbackSlot {
    fn new(callback: usize, context: usize) -> Arc<Self> {
        let slot = Arc::new(Self {
            callback,
            context,
            rundown: UnsafeCell::new(0),
        });
        // SAFETY: `slot.rundown` is at its final heap address inside `Arc`.
        unsafe { rundown::ExInitializeRundownProtection(slot.rundown.get()) };
        slot
    }

    fn acquire(&self) -> Option<rundown::RundownGuard> {
        // SAFETY: `self.rundown` was initialized by `new`.
        unsafe { rundown::RundownGuard::acquire(self.rundown.get()) }
    }

    fn wait_for_release(&self) {
        // SAFETY: `self.rundown` was initialized by `new` and called at `PASSIVE_LEVEL`.
        unsafe { rundown::ExWaitForRundownProtectionRelease(self.rundown.get()) };
    }
}

/// Cursor passed to SEH `Guard::Undo` so an unhandled exception inside a
/// termination callback releases rundown on BOTH the active slot and all
/// remaining snapshotted slots.
///
/// Tuple order `(RundownGuard, Arc<RmCallbackSlot>)` ensures `RundownGuard`
/// drops before `Arc<RmCallbackSlot>`.
struct RmDispatchCursor {
    slots: *mut Vec<Option<(rundown::RundownGuard, Arc<RmCallbackSlot>)>>,
    index: usize,
}

/// Release rundown on all remaining snapshotted slots if a callback unwinds.
///
/// # Safety
/// `ctx` points to a live [`RmDispatchCursor`] on the unwinding stack frame.
unsafe fn release_rm_slots_unwind(ctx: *mut c_void) {
    // SAFETY: per the contract.
    let cursor = unsafe { &mut *ctx.cast::<RmDispatchCursor>() };
    // SAFETY: `cursor.slots` points to the caller's live `Vec`.
    let slots = unsafe { &mut *cursor.slots };
    for slot_opt in slots.iter_mut().skip(cursor.index) {
        drop(slot_opt.take());
    }
}

/// Logon-session state and termination callbacks guarded by `LOGON_SESSIONS`.
struct LogonTable {
    sessions: BTreeMap<LuidKey, LogonSession>,
    callbacks: Vec<Arc<RmCallbackSlot>>,
}

/// Kernel logon-session table (`SeCreateLogonSession` / `SeDeleteLogonSession`).
static LOGON_SESSIONS: SpinLock<LogonTable> = SpinLock::new(
    Rank::TableLeaf,
    LogonTable {
        sessions: BTreeMap::new(),
        callbacks: Vec::new(),
    },
);

/// Maximum concurrent `\SeRmCommandPort` client communication handles.
const MAX_RM_CLIENTS: usize = 64;

/// Kernel handle to the permanent `\SeRmCommandPort` connection port.
static RM_PORT_HANDLE: AtomicUsize = AtomicUsize::new(0);

/// Kernel handle to our client connection to `\SeLsaCommandPort` once open.
static LSA_CLIENT_PORT: AtomicUsize = AtomicUsize::new(0);

/// Convert a [`LUID`] to its packed 64-bit key.
#[inline]
pub const fn luid_key(luid: LUID) -> u64 {
    ((luid.HighPart as u32 as u64) << 32) | (luid.LowPart as u64)
}

/// Register a logon session in the RM table (idempotent for existing LUIDs).
pub fn create_logon_session(luid: LUID) -> NTSTATUS {
    let key = LuidKey(luid_key(luid));
    let mut table = LOGON_SESSIONS.lock();
    table
        .sessions
        .entry(key)
        .and_modify(|s| s.ref_count = s.ref_count.saturating_add(1))
        .or_insert(LogonSession {
            ref_count: 1,
            notify_on_terminate: false,
        });
    STATUS_SUCCESS
}

/// Remove a logon session from the RM table, decrementing its reference count
/// and invoking any registered termination callbacks when the last reference
/// drops and the session was marked for notification.
pub fn delete_logon_session(mut luid: LUID) -> NTSTATUS {
    let key = LuidKey(luid_key(luid));
    let mut callbacks: Vec<Option<(rundown::RundownGuard, Arc<RmCallbackSlot>)>> = {
        let mut table = LOGON_SESSIONS.lock();
        let notify = {
            let Some(sess) = table.sessions.get_mut(&key) else {
                return STATUS_NO_SUCH_LOGON_SESSION;
            };
            if sess.ref_count > 1 {
                sess.ref_count -= 1;
                return STATUS_SUCCESS;
            }
            sess.notify_on_terminate
        };
        table.sessions.remove(&key);
        if notify {
            let mut snap = Vec::new();
            for slot in &table.callbacks {
                if let Some(guard) = slot.acquire() {
                    snap.push(Some((guard, Arc::clone(slot))));
                }
            }
            snap
        } else {
            Vec::new()
        }
    };
    let count = callbacks.len();
    for i in 0..count {
        let Some((cb_addr, ctx_addr)) = callbacks[i].as_ref().map(|(_, s)| (s.callback, s.context))
        else {
            continue;
        };
        let mut cursor = RmDispatchCursor {
            slots: &raw mut callbacks,
            index: i,
        };
        let guard = Guard::Undo {
            undo: release_rm_slots_unwind,
            context: (&raw mut cursor).cast(),
        };
        // SAFETY: `cb_addr` was registered via
        // `SeRegisterLogonSessionTerminatedRoutineEx` and rundown keeps the
        // registering driver image alive through the call with no lock held.
        unsafe {
            seh::call(cb_addr, [ctx_addr, (&raw mut luid).addr(), 0, 0], &guard);
        }
        drop(callbacks[i].take());
    }
    STATUS_SUCCESS
}

/// [`SeMarkLogonSessionForTerminationNotification`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-semarklogonsessionforterminationnotification):
/// mark the logon session identified by `logon_id` so termination callbacks run
/// when it is deleted (`mrxsmb.sys`).
///
/// # Safety
/// `logon_id` must be null or point to a readable `LUID`.
#[allow(non_snake_case)]
pub unsafe extern "C" fn SeMarkLogonSessionForTerminationNotification(
    logon_id: *const LUID,
) -> NTSTATUS {
    if logon_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    let luid = unsafe { logon_id.read_unaligned() };
    let key = LuidKey(luid_key(luid));
    let mut table = LOGON_SESSIONS.lock();
    if let Some(sess) = table.sessions.get_mut(&key) {
        sess.notify_on_terminate = true;
        STATUS_SUCCESS
    } else {
        STATUS_NO_SUCH_LOGON_SESSION
    }
}

/// [`SeRegisterLogonSessionTerminatedRoutineEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seregisterlogonsessionterminatedroutineex):
/// register a callback invoked when a marked logon session terminates (`mrxsmb.sys`).
///
/// # Safety
/// `callback` must be a valid `PSE_LOGON_SESSION_TERMINATED_ROUTINE_EX`
/// function pointer valid for `context` until unregistered.
#[allow(non_snake_case)]
pub unsafe extern "C" fn SeRegisterLogonSessionTerminatedRoutineEx(
    callback: *mut core::ffi::c_void,
    context: *mut core::ffi::c_void,
) -> NTSTATUS {
    if callback.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let slot = RmCallbackSlot::new(callback.addr(), context.addr());
    let mut table = LOGON_SESSIONS.lock();
    table.callbacks.push(slot);
    STATUS_SUCCESS
}

/// [`SeUnregisterLogonSessionTerminatedRoutineEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seunregisterlogonsessionterminatedroutineex):
/// unregister a previously registered logon-session termination callback (`mrxsmb.sys`).
#[allow(non_snake_case)]
pub extern "C" fn SeUnregisterLogonSessionTerminatedRoutineEx(
    callback: *mut core::ffi::c_void,
    context: *mut core::ffi::c_void,
) -> NTSTATUS {
    let removed = {
        let mut table = LOGON_SESSIONS.lock();
        table
            .callbacks
            .iter()
            .position(|s| s.callback == callback.addr() && s.context == context.addr())
            .map(|pos| table.callbacks.remove(pos))
    };
    let Some(slot) = removed else {
        return STATUS_NOT_FOUND;
    };
    // Wait outside all locks for any in-flight `delete_logon_session` callbacks
    // on this registration to finish before returning so the driver can unload.
    slot.wait_for_release();
    STATUS_SUCCESS
}

/// Initialize the Security Reference Monitor Phase 1 namespace objects
/// (`\SECURITY`, `\SECURITY\LSA_AUTHENTICATION_INITIALIZED`,
/// `\SeRmCommandPort`) and start the RM command server thread.
pub fn init() -> Result<(), &'static str> {
    // Seed the well-known SYSTEM logon session (`0x3e7`) that `PsInitialSystemProcess`
    // and boot tokens already carry.
    let _ = create_logon_session(LUID {
        LowPart: 0x3e7,
        HighPart: 0,
    });

    // 1. Create permanent `\SECURITY` object directory.
    let sec_dir_name: Vec<u16> = "\\SECURITY".encode_utf16().collect();
    let dir_sd = nk_se::sddl::parse("O:SYG:SYD:(A;;0x000F000F;;;SY)(A;;0x00020003;;;WD)").ok();
    let (dir_body, _) =
        ob::create_directory_with_sd(None, &sec_dir_name, true, true, dir_sd.as_deref())
            .map_err(|_| "cannot create \\SECURITY directory")?;
    // Release the returned reference; the permanent namespace entry holds one.
    // SAFETY: `dir_body` is a live referenced permanent directory object.
    unsafe { object::dereference(dir_body) };

    // 2. Create permanent notification event `\SECURITY\LSA_AUTHENTICATION_INITIALIZED`.
    let ev_name: Vec<u16> = "\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED"
        .encode_utf16()
        .collect();
    let ev_leaf: Vec<u16> = "LSA_AUTHENTICATION_INITIALIZED".encode_utf16().collect();
    let ev_body = object::create_named(
        &object::EVENT_TYPE,
        size_of::<nk_ntabi::ke::KEVENT>(),
        &ev_leaf,
    )
    .ok_or("no memory for LSA_AUTHENTICATION_INITIALIZED event")?;
    // SAFETY: fresh zeroed `KEVENT`; initialize as unsignaled NotificationEvent (0).
    unsafe {
        crate::ke::wait::KeInitializeEvent(ev_body.cast(), 0, 0);
        if let Ok(sd) = nk_se::sddl::parse("O:SYG:SYD:(A;;0x001F0003;;;SY)(A;;0x00100001;;;WD)") {
            let _ = ob::security::set(ev_body, &sd);
        }
        object::set_permanent(ev_body, true);
    }
    // SAFETY: `ev_body` is a live permanent `EVENT_TYPE` object.
    if unsafe { ob::insert(&ev_name, ev_body) } != STATUS_SUCCESS {
        // SAFETY: failed to insert; drop creation reference.
        unsafe { object::dereference(ev_body) };
        return Err("cannot insert \\SECURITY\\LSA_AUTHENTICATION_INITIALIZED");
    }

    // 3. Create permanent `\SeRmCommandPort` LPC server port.
    let port_name_buf: Vec<u16> = "\\SeRmCommandPort".encode_utf16().collect();
    // SAFETY: kernel-mode initialization of `\SeRmCommandPort`.
    let rq = unsafe { crate::svc::capture::Requestor::kernel() };
    let Ok(port_h) = alpc::create_kernel_port(
        &rq,
        &port_name_buf,
        OBJ_CASE_INSENSITIVE | OBJ_PERMANENT | OBJ_KERNEL_HANDLE,
        0,
        RM_MAX_MESSAGE_LENGTH,
    ) else {
        return Err("cannot create \\SeRmCommandPort");
    };
    RM_PORT_HANDLE.store(port_h.as_usize(), Ordering::Release);

    // 4. Spawn the kernel RM command server thread.
    let mut th_handle: *mut c_void = core::ptr::null_mut();
    // SAFETY: kernel-mode thread creation with valid start routine.
    let st = unsafe {
        crate::ps::PsCreateSystemThread(
            &raw mut th_handle,
            0x001F_FFFF,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            Some(rm_command_server),
            core::ptr::null_mut(),
        )
    };
    if st != STATUS_SUCCESS {
        return Err("cannot spawn \\SeRmCommandPort server thread");
    }
    let _ = handle::close_for(th_handle.addr() as u64, nk_ob::handles::Mode::Kernel);
    Ok(())
}

/// Attempt to connect to `lsass.exe`'s `\SeLsaCommandPort` if it has been
/// created and we have not yet connected.
fn try_connect_lsa_port(rq: &crate::svc::capture::Requestor<'_>) {
    if LSA_CLIENT_PORT.load(Ordering::Acquire) != 0 {
        return;
    }
    let lsa_name_buf: Vec<u16> = "\\SeLsaCommandPort".encode_utf16().collect();
    match alpc::connect_kernel_port(rq, &lsa_name_buf, nk_alpc::SECURITY_IMPERSONATION) {
        Ok(client_h) => {
            if crate::kd::trace_miss() {
                kprintln!("se-rm: connect \\SeLsaCommandPort -> 0x0 h={client_h:?}");
            }
            LSA_CLIENT_PORT.store(client_h.as_usize(), Ordering::Release);
        }
        Err(st) => {
            if crate::kd::trace_miss() {
                kprintln!("se-rm: connect \\SeLsaCommandPort -> {st:#x}");
            }
        }
    }
}

/// Dedicated kernel thread servicing `\SeRmCommandPort` connections and
/// RM command requests from `lsass.exe`.
///
/// # Safety
/// Must be spawned by `se::rm::init` after `RM_PORT_HANDLE` is initialized.
unsafe extern "C" fn rm_command_server(_ctx: *mut c_void) {
    let port_h = nk_ntabi::ob::Handle::from_usize(RM_PORT_HANDLE.load(Ordering::Acquire));
    // SAFETY: dedicated kernel-mode system thread servicing `\SeRmCommandPort`.
    let rq = unsafe { crate::svc::capture::Requestor::kernel() };
    let mut pending_reply: Option<(PORT_MESSAGE, Vec<u8>)> = None;
    let mut active_clients: Vec<(usize, usize)> = Vec::new();
    let mut consecutive_errs: u32 = 0;

    loop {
        let send = pending_reply.take();
        let flags = if send.is_some() {
            nk_ntabi::alpc::ALPC_MSGFLG_LPC_MODE | nk_ntabi::alpc::ALPC_MSGFLG_REPLY_MESSAGE
        } else {
            nk_ntabi::alpc::ALPC_MSGFLG_LPC_MODE
        };
        let (recv_hdr, recv_payload) =
            match alpc::send_wait_receive_kernel(&rq, port_h, flags, send, RM_MAX_MESSAGE_LENGTH) {
                Ok(msg) => msg,
                Err(st) => {
                    if crate::kd::trace_miss() {
                        kprintln!("se-rm: reply_wait_receive_port -> {st:#x}");
                    }
                    consecutive_errs = consecutive_errs.saturating_add(1);
                    if consecutive_errs >= 16 {
                        // SAFETY: passive-level delay to avoid spinning on repeated ALPC errors.
                        let _ = unsafe { crate::ke::wait::wait(None, Some(-100_000)) };
                    } else {
                        crate::ke::thread::yield_now();
                    }
                    continue;
                }
            };
        consecutive_errs = 0;

        let msg_type = recv_hdr.Type & 0xFF;
        let data_len = recv_payload.len().min(RM_BUF_PAYLOAD);
        let client_pid = recv_hdr.ClientId.UniqueProcess.addr();

        match msg_type {
            nk_ntabi::alpc::LPC_CONNECTION_REQUEST => {
                if crate::kd::trace_miss() {
                    kprintln!(
                        "se-rm: connect pid={} tid={} len={} data={:02x?}",
                        client_pid,
                        recv_hdr.ClientId.UniqueThread.addr(),
                        data_len,
                        &recv_payload[..data_len.min(32)]
                    );
                }
                let accept = active_clients.len() < MAX_RM_CLIENTS;
                match alpc::accept_kernel_connect(&rq, None, &recv_hdr, recv_payload, accept) {
                    Ok(Some(comm_h)) if accept => {
                        let comp = match alpc::complete_connect_port(&rq, comm_h) {
                            Ok(s) | Err(s) => s,
                        };
                        if crate::kd::trace_miss() {
                            kprintln!("se-rm: accepted h={comm_h:?} complete={comp:#x}");
                        }
                        if comp == STATUS_SUCCESS {
                            active_clients.push((client_pid, comm_h.as_usize()));
                            try_connect_lsa_port(&rq);
                        } else {
                            let _ =
                                handle::close_for(comm_h.as_u64(), nk_ob::handles::Mode::Kernel);
                        }
                    }
                    Ok(_) => {}
                    Err(acc) => {
                        if crate::kd::trace_miss() {
                            kprintln!("se-rm: accept_kernel_connect failed: {acc:#x}");
                        }
                    }
                }
            }
            nk_ntabi::alpc::LPC_REQUEST => {
                let cmd = if data_len >= 4 {
                    u32::from_le_bytes([
                        recv_payload[0],
                        recv_payload[1],
                        recv_payload[2],
                        recv_payload[3],
                    ])
                } else {
                    0
                };
                if crate::kd::trace_miss() {
                    kprintln!(
                        "se-rm: request msg_id={} cmd={cmd} len={} data={:02x?}",
                        recv_hdr.MessageId,
                        data_len,
                        &recv_payload[..data_len.min(32)]
                    );
                }
                try_connect_lsa_port(&rq);

                // Dispatch RM commands observed from `lsass.exe`:
                // - cmd 2 (`RmCreateLogonSession`): LUID at payload[4..12].
                // - cmd 3 (`RmDeleteLogonSession`): LUID at payload[4..12].
                // - cmd 1/4/5/6 (audit policy / account info): acknowledge success.
                let ret_status = match cmd {
                    2 if data_len >= 12 => {
                        let luid = LUID {
                            LowPart: u32::from_le_bytes([
                                recv_payload[4],
                                recv_payload[5],
                                recv_payload[6],
                                recv_payload[7],
                            ]),
                            HighPart: i32::from_le_bytes([
                                recv_payload[8],
                                recv_payload[9],
                                recv_payload[10],
                                recv_payload[11],
                            ]),
                        };
                        create_logon_session(luid)
                    }
                    3 if data_len >= 12 => {
                        let luid = LUID {
                            LowPart: u32::from_le_bytes([
                                recv_payload[4],
                                recv_payload[5],
                                recv_payload[6],
                                recv_payload[7],
                            ]),
                            HighPart: i32::from_le_bytes([
                                recv_payload[8],
                                recv_payload[9],
                                recv_payload[10],
                                recv_payload[11],
                            ]),
                        };
                        delete_logon_session(luid)
                    }
                    _ => STATUS_SUCCESS,
                };

                // Build reply: `PORT_MESSAGE` header + 8-byte `RM_REPLY_MESSAGE`
                // (`ReturnedStatus: NTSTATUS` + padding).
                let mut hdr = RmMessage::zeroed().header;
                hdr.ClientId = recv_hdr.ClientId;
                hdr.MessageId = recv_hdr.MessageId;
                hdr.DataLength = 8;
                hdr.TotalLength = (size_of::<PORT_MESSAGE>() + 8) as u16;
                let mut payload = alloc::vec![0u8; 8];
                payload[0..4].copy_from_slice(&ret_status.to_le_bytes());
                pending_reply = Some((hdr, payload));
            }
            nk_ntabi::alpc::LPC_PORT_CLOSED | 8 => {
                if crate::kd::trace_miss() {
                    kprintln!("se-rm: client closed (type={msg_type}) pid={client_pid}");
                }
                if let Some(pos) = active_clients.iter().position(|&(p, _)| p == client_pid) {
                    let (_, h) = active_clients.swap_remove(pos);
                    let _ = handle::close_for(h as u64, nk_ob::handles::Mode::Kernel);
                }
            }
            _ => {
                if crate::kd::trace_miss() {
                    kprintln!("se-rm: unhandled msg_type={msg_type} len={data_len}");
                }
            }
        }
    }
}
