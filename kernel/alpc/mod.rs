//! Kernel Advanced Local Procedure Call (ALPC) and legacy LPC subsystem.
//!
//! Backs `ALPC_PORT_TYPE` ("ALPC Port") objects on top of [`nk_alpc::Engine`],
//! integrates with `kernel/io/completion.rs` for `ntdll!TpAllocAlpcCompletion`
//! (`AlpcAssociateCompletionPortInformation`), and provides all 23 `NtAlpc*`
//! and 6 legacy `Nt*Port` system services (plus the 15 `ZwAlpc*` kernel
//! exports used by `msrpc.sys`).

#![allow(non_snake_case)]

use crate::ex::pushlock::PushLock;
use crate::io::completion;
use crate::ke::wait;
use crate::mm::view;
use crate::ob::object::ObRef;
use crate::ob::{self, handle, object};
use crate::ps;
use crate::svc::capture;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::size_of;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_alpc::{
    AlpcError, Engine, HandleTransfer, Message, MessageId, PortId, ReplyOutcome, ViewTransfer, Wake,
};
use nk_ntabi::alpc::*;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ke::{DISPATCHER_HEADER, KEVENT};
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::*;
use nk_ntabi::user::CLIENT_ID;
use nk_ob::handles::Attributes;

const OBJ_INHERIT: u32 = 0x2;
const OBJ_PERMANENT: u32 = 0x10;
const OBJ_OPENIF: u32 = 0x80;
const OBJ_KERNEL_HANDLE: u32 = 0x200;

const PAGE_READWRITE: u32 = 0x04;
const VIEW_UNMAP: u32 = 2;
const MAX_INLINE_MSG: usize = 65536;
const RECENT_SENDER_CAP: usize = 256;

/// Heap-allocated `KEVENT` owned via [`Arc`] so synchronous reply/connect
/// waiters can never suffer a use-after-free on timeout races.
struct WaiterEvent {
    ev: UnsafeCell<KEVENT>,
}

// SAFETY: `KEVENT` synchronization is mediated by the kernel dispatcher lock.
unsafe impl Sync for WaiterEvent {}
// SAFETY: `KEVENT` can be signaled from any thread.
unsafe impl Send for WaiterEvent {}

impl WaiterEvent {
    fn new() -> Arc<Self> {
        // SAFETY: `KEVENT` is a POD struct initialized immediately below.
        let ev = unsafe { core::mem::zeroed() };
        let w = Arc::new(Self {
            ev: UnsafeCell::new(ev),
        });
        // SAFETY: freshly initialized notification event before sharing.
        unsafe {
            wait::KeInitializeEvent(w.ev.get(), 0 /* NotificationEvent */, 0)
        };
        w
    }

    fn token(this: &Arc<Self>) -> usize {
        Arc::as_ptr(this).addr()
    }

    fn signal(&self) {
        // SAFETY: `self.ev` is a live `KEVENT`.
        unsafe { wait::KeSetEvent(self.ev.get(), 0, 0) };
    }

    fn wait_until(&self, timeout: Option<i64>, alertable: bool, mode: i8) -> NTSTATUS {
        let deadline = timeout.map(|due| {
            if due == 0 {
                0
            } else {
                nk_ke::wait::deadline(due, crate::ke::time::system_time())
            }
        });
        // SAFETY: `self.ev` is kept alive by the caller's `Arc`.
        unsafe {
            wait::wait_as(
                Some(self.ev.get().cast::<DISPATCHER_HEADER>()),
                deadline,
                mode,
                alertable,
            ) as NTSTATUS
        }
    }
}

/// Body of an `ALPC_PORT_TYPE` ("ALPC Port") object.
#[repr(C)]
pub struct AlpcPort {
    /// Signaled whenever the port's inbox is non-empty (`NotificationEvent`).
    /// Must remain the first field so `NtWaitForSingleObject` can wait on it.
    ready: KEVENT,
    id: PortId,
    /// Optional referenced `IO_COMPLETION_TYPE` body pointer (`0` if none).
    iocp_ref: AtomicUsize,
    owner_pid: usize,
}

/// Thread-safe owned reference to a kernel object stored inside `AlpcState`.
struct SendRef(usize);

impl SendRef {
    fn from_obref(r: ObRef) -> Self {
        Self(r.into_raw().expose_provenance())
    }

    fn body(&self) -> *mut u8 {
        core::ptr::with_exposed_provenance_mut(self.0)
    }
}

impl Drop for SendRef {
    fn drop(&mut self) {
        if self.0 != 0 {
            let ptr = self.body();
            // SAFETY: `SendRef` owns one reference from `ObRef::into_raw`.
            unsafe { object::dereference(ptr) };
        }
    }
}

struct AlpcSection {
    id: u64,
    port_id: PortId,
    section: SendRef,
    size: usize,
}

struct SecCtx {
    handle: usize,
    port_id: PortId,
    _token: Option<SendRef>,
}

struct AlpcState {
    engine: Engine,
    /// Live `(PortId, *mut AlpcPort)` table. Entries exist until `deleted()`.
    ports: Vec<(PortId, usize)>,
    /// Live waiter events keyed by `WaiterEvent::token`.
    waiters: Vec<(usize, Arc<WaiterEvent>)>,
    /// Port sections (`NtAlpcCreatePortSection`).
    sections: Vec<AlpcSection>,
    next_section_id: u64,
    /// Resource reserves (`NtAlpcCreateResourceReserve`).
    reserves: Vec<(usize, PortId, usize)>,
    next_reserve_id: usize,
    /// Security contexts (`NtAlpcCreateSecurityContext`).
    sec_ctxs: Vec<SecCtx>,
    next_sec_id: usize,
    /// Ring buffer of recent `(msg_id, pid, tid)` for `NtAlpcOpenSender*` /
    /// `NtAlpcImpersonateClientOfPort`.
    recent_senders: Vec<(u32, usize, usize)>,
}

impl AlpcState {
    const fn new() -> Self {
        Self {
            engine: Engine::new(),
            ports: Vec::new(),
            waiters: Vec::new(),
            sections: Vec::new(),
            next_section_id: 1,
            reserves: Vec::new(),
            next_reserve_id: 1,
            sec_ctxs: Vec::new(),
            next_sec_id: 1,
            recent_senders: Vec::new(),
        }
    }

    fn record_sender(&mut self, msg_id: u32, pid: usize, tid: usize) {
        if self.recent_senders.len() >= RECENT_SENDER_CAP {
            self.recent_senders.remove(0);
        }
        self.recent_senders.push((msg_id, pid, tid));
    }

    fn lookup_sender(&self, msg_id: u32) -> Option<(usize, usize)> {
        self.recent_senders
            .iter()
            .rev()
            .find(|&&(id, _, _)| id == msg_id)
            .map(|&(_, pid, tid)| (pid, tid))
    }

    fn port_body(&self, id: PortId) -> Option<*mut AlpcPort> {
        self.ports
            .iter()
            .find(|&&(pid, _)| pid == id)
            .map(|&(_, ptr)| core::ptr::with_exposed_provenance_mut(ptr))
    }
}

/// Global ALPC state lock. Never held across dispatcher waits, `KeSetEvent`,
/// `io::completion::post`, `ob::insert_named`, or `mm::view` calls
/// (see `doc/LOCKING.md`).
static STATE: PushLock<AlpcState> = PushLock::new(AlpcState::new());

fn alpc_err(e: AlpcError) -> NTSTATUS {
    match e {
        AlpcError::InvalidPort => STATUS_INVALID_PORT_HANDLE,
        AlpcError::Disconnected => STATUS_PORT_DISCONNECTED,
        AlpcError::MessageTooLong => STATUS_PORT_MESSAGE_TOO_LONG,
        AlpcError::ReplyMismatch => STATUS_REPLY_MESSAGE_MISMATCH,
        AlpcError::NotFound => STATUS_NOT_FOUND,
        AlpcError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// Prepared wake notifications with live object references safe to fire after
/// dropping `STATE`.
struct ReadyWake {
    port: Option<ObRef>,
    iocp: Option<(ObRef, usize)>,
    waiter: Option<Arc<WaiterEvent>>,
}

impl ReadyWake {
    fn prepare(st: &mut AlpcState, wake: Wake) -> Self {
        let port = wake.port.and_then(|pid| {
            let ptr = st.port_body(pid)?;
            // SAFETY: `ptr` is live while `STATE` is held (removed in `deleted`).
            unsafe { ObRef::try_new(ptr.cast()) }
        });
        let iocp = wake.iocp.and_then(|(body, key)| {
            if body == 0 {
                return None;
            }
            let ptr = core::ptr::with_exposed_provenance_mut::<u8>(body);
            // SAFETY: `iocp_ref` on the port keeps `ptr` referenced while under `STATE`.
            unsafe { Some((ObRef::new(ptr), key)) }
        });
        let waiter = wake.waiter_token.and_then(|tok| {
            st.waiters
                .iter()
                .find(|(t, _)| *t == tok)
                .map(|(_, ev)| ev.clone())
        });
        Self { port, iocp, waiter }
    }

    fn fire(self) {
        if let Some(port) = self.port {
            let p = port.body().cast::<AlpcPort>();
            // SAFETY: `port` keeps the `AlpcPort` alive.
            unsafe { wait::KeSetEvent(&raw mut (*p).ready, 0, 0) };
        }
        if let Some((iocp, key)) = self.iocp {
            // SAFETY: `iocp` keeps the `IO_COMPLETION_TYPE` object alive.
            let _ = unsafe { completion::post(iocp.body(), key, 0, STATUS_SUCCESS, 0) };
        }
        if let Some(ev) = self.waiter {
            ev.signal();
        }
    }
}

/// Allocate and initialize an `ALPC_PORT_TYPE` object body bound to `port_id`.
fn alloc_port_object(port_id: PortId, leaf_name: Option<&[u16]>) -> Result<ObRef, NTSTATUS> {
    let body = match leaf_name {
        Some(n) if !n.is_empty() => {
            object::create_named(&object::ALPC_PORT_TYPE, size_of::<AlpcPort>(), n)
        }
        _ => object::create(&object::ALPC_PORT_TYPE, size_of::<AlpcPort>()),
    }
    .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;

    let p = body.cast::<AlpcPort>();
    let pid = ps::process::PsGetCurrentProcessId() as usize;
    // SAFETY: `body` is freshly allocated storage of `size_of::<AlpcPort>()`.
    unsafe {
        wait::KeInitializeEvent(&raw mut (*p).ready, 0 /* NotificationEvent */, 0);
        (&raw mut (*p).id).write(port_id);
        (&raw mut (*p).iocp_ref).write(AtomicUsize::new(0));
        (&raw mut (*p).owner_pid).write(pid);
    }
    // SAFETY: `body` has 1 creator reference which `ObRef::adopt` takes over.
    Ok(unsafe { ObRef::adopt(body) })
}

/// `ALPC_PORT_TYPE` delete procedure: disconnect the port, drop any associated
/// IOCP reference, and remove it from the engine.
///
/// # Safety
/// `body` is a live `AlpcPort` with zero remaining references.
pub unsafe extern "C" fn deleted(body: *mut c_void) {
    let p = body.cast::<AlpcPort>();
    // SAFETY: exclusive access during object deletion.
    let (id, iocp_ptr) = unsafe { ((*p).id, (*p).iocp_ref.swap(0, Ordering::AcqRel)) };

    let ready_wakes = {
        let mut st = STATE.lock();
        st.ports.retain(|&(pid, _)| pid != id);
        if st.ports.is_empty() {
            st.ports.shrink_to_fit();
        }
        st.sections.retain(|s| s.port_id != id);
        if st.sections.is_empty() {
            st.sections.shrink_to_fit();
        }
        st.reserves.retain(|r| r.1 != id);
        if st.reserves.is_empty() {
            st.reserves.shrink_to_fit();
        }
        st.sec_ctxs.retain(|c| c.port_id != id);
        if st.sec_ctxs.is_empty() {
            st.sec_ctxs.shrink_to_fit();
        }
        let wakes = st.engine.remove_port(id);
        wakes
            .into_iter()
            .map(|w| ReadyWake::prepare(&mut st, w))
            .collect::<Vec<_>>()
    };
    for rw in ready_wakes {
        rw.fire();
    }
    if iocp_ptr != 0 {
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(iocp_ptr);
        // SAFETY: `iocp_ref` held one reference to the `IO_COMPLETION_TYPE` object.
        unsafe { object::dereference(ptr) };
    }
}

fn current_ids() -> (usize, usize) {
    (
        ps::process::PsGetCurrentProcessId() as usize,
        ps::process::PsGetCurrentThreadId() as usize,
    )
}

fn ref_port(port_handle: *mut c_void, mode: i8) -> Result<(ObRef, PortId), NTSTATUS> {
    let (held, _) = handle::reference_for(
        port_handle as u64,
        Some(&raw const object::ALPC_PORT_TYPE),
        0,
        capture::handle_mode(mode),
    )?;
    // SAFETY: `held` is a live `AlpcPort`.
    let id = unsafe { (*held.body().cast::<AlpcPort>()).id };
    Ok((held, id))
}

fn open_port_handle(body: *mut u8, attrs: u32, mode: i8) -> Result<u64, NTSTATUS> {
    let kernel_handle = !capture::is_user(mode) || (attrs & OBJ_KERNEL_HANDLE) != 0;
    // SAFETY: caller keeps `body` alive across handle creation.
    unsafe {
        handle::open_with(
            body,
            0x001F_0001, // PORT_ALL_ACCESS
            Attributes {
                inherit: (attrs & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    }
}

/// Capture an incoming `PORT_MESSAGE` + payload bytes from caller memory.
///
/// # Safety
/// `msg_ptr` satisfies `mode` (`PreviousMode`).
unsafe fn capture_port_message(
    msg_ptr: *const PORT_MESSAGE,
    mode: i8,
) -> Result<(PORT_MESSAGE, Vec<u8>), NTSTATUS> {
    // SAFETY: per the contract.
    let hdr = unsafe { capture::read(msg_ptr, mode) }?;
    let data_len = usize::from(hdr.DataLength);
    let total_len = usize::from(hdr.TotalLength);
    if total_len < size_of::<PORT_MESSAGE>() || data_len > MAX_INLINE_MSG {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let payload = if data_len > 0 {
        // SAFETY: payload immediately follows `PORT_MESSAGE`.
        let payload_ptr = unsafe { msg_ptr.cast::<u8>().add(size_of::<PORT_MESSAGE>()) };
        // SAFETY: per the contract.
        unsafe { capture::capture_bytes(payload_ptr, data_len, mode) }?
    } else {
        Vec::new()
    };
    Ok((hdr, payload))
}

/// Write a `PORT_MESSAGE` + payload into caller memory (checking optional
/// `buffer_length` in/out parameter).
///
/// # Safety
/// `dst` and `buf_len_ptr` satisfy `mode`.
unsafe fn write_port_message(
    dst: *mut PORT_MESSAGE,
    buf_len_ptr: *mut usize,
    msg: &Message,
    mode: i8,
) -> Result<(), NTSTATUS> {
    let needed = size_of::<PORT_MESSAGE>() + msg.payload.len();
    if !buf_len_ptr.is_null() {
        // SAFETY: per the contract.
        let avail = unsafe { capture::read(buf_len_ptr, mode) }?;
        if avail < needed {
            // SAFETY: report required size to caller.
            let _ = unsafe { capture::write(buf_len_ptr, needed, mode) };
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
    }
    let hdr = PORT_MESSAGE {
        DataLength: msg.payload.len() as u16,
        TotalLength: needed as u16,
        Type: msg.msg_type,
        DataInfoOffset: msg.data_info_offset,
        ClientId: CLIENT_ID {
            UniqueProcess: core::ptr::with_exposed_provenance_mut(msg.client_pid),
            UniqueThread: core::ptr::with_exposed_provenance_mut(msg.client_tid),
        },
        MessageId: msg.id.0,
        _pad: 0,
        ClientViewSizeOrCallbackId: msg.callback_id,
    };
    // SAFETY: per the contract.
    unsafe { capture::write(dst, hdr, mode) }?;
    if !msg.payload.is_empty() {
        // SAFETY: payload follows `PORT_MESSAGE`.
        let payload_dst = unsafe { dst.cast::<u8>().add(size_of::<PORT_MESSAGE>()) };
        // SAFETY: per the contract.
        unsafe { capture::copy_to_caller(payload_dst, &msg.payload, mode) }?;
    }
    if !buf_len_ptr.is_null() {
        // SAFETY: per the contract.
        unsafe { capture::write(buf_len_ptr, needed, mode) }?;
    }
    Ok(())
}

/// Capture optional send message attributes (DataView, Handle, Context).
///
/// # Safety
/// `attr_ptr` is null or satisfies `mode`.
unsafe fn capture_send_attrs(
    attr_ptr: *const ALPC_MESSAGE_ATTRIBUTES,
    mode: i8,
) -> Result<(Option<ViewTransfer>, Option<HandleTransfer>, usize), NTSTATUS> {
    if attr_ptr.is_null() {
        return Ok((None, None, 0));
    }
    // SAFETY: per the contract.
    let hdr = unsafe { capture::read(attr_ptr, mode) }?;
    let valid = hdr.ValidAttributes & hdr.AllocatedAttributes;
    let base = attr_ptr.cast::<u8>();

    let mut view_tx = None;
    if (valid & ALPC_MESSAGE_VIEW_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_VIEW_ATTRIBUTE)
    {
        // SAFETY: per the contract.
        let v = unsafe { capture::read(base.add(off).cast::<ALPC_DATA_VIEW_ATTR>(), mode) }?;
        view_tx = Some(ViewTransfer {
            section_id: v.SectionHandle as u64,
            view_size: v.ViewSize,
        });
    }

    let mut handle_tx = None;
    if (valid & ALPC_MESSAGE_HANDLE_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_HANDLE_ATTRIBUTE)
    {
        // SAFETY: per the contract.
        let h = unsafe { capture::read(base.add(off).cast::<ALPC_HANDLE_ATTR>(), mode) }?;
        if !h.Handle.is_null() {
            let (obj, _) =
                handle::reference_for(h.Handle as u64, None, 0, capture::handle_mode(mode))?;
            handle_tx = Some(HandleTransfer {
                object_body: obj.into_raw().expose_provenance(),
                object_type: h.ObjectType,
                desired_access: h.DesiredAccess,
            });
        }
    }

    let mut msg_ctx = 0usize;
    if (valid & ALPC_MESSAGE_CONTEXT_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
    {
        // SAFETY: per the contract.
        let c = unsafe { capture::read(base.add(off).cast::<ALPC_CONTEXT_ATTR>(), mode) }?;
        msg_ctx = c.MessageContext.addr();
    }

    Ok((view_tx, handle_tx, msg_ctx))
}

/// Populate `ReceiveMessageAttributes` in caller memory for a delivered message.
///
/// # Safety
/// `attr_ptr` is null or satisfies `mode`.
unsafe fn write_recv_attrs(
    attr_ptr: *mut ALPC_MESSAGE_ATTRIBUTES,
    msg: &Message,
    mode: i8,
) -> Result<(), NTSTATUS> {
    if attr_ptr.is_null() {
        return Ok(());
    }
    // SAFETY: per the contract.
    let mut hdr = unsafe { capture::read(attr_ptr, mode) }?;
    let alloc = hdr.AllocatedAttributes;
    let base = attr_ptr.cast::<u8>();
    let mut valid = 0u32;

    if let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_CONTEXT_ATTRIBUTE) {
        let ctx = ALPC_CONTEXT_ATTR {
            PortContext: core::ptr::with_exposed_provenance_mut(msg.port_context),
            MessageContext: core::ptr::with_exposed_provenance_mut(msg.message_context),
            Sequence: msg.sequence,
            MessageId: msg.id.0,
            CallbackId: msg.callback_id as u32,
            _pad: 0,
        };
        // SAFETY: per the contract.
        unsafe { capture::write(base.add(off).cast::<ALPC_CONTEXT_ATTR>(), ctx, mode) }?;
        valid |= ALPC_MESSAGE_CONTEXT_ATTRIBUTE;
    }

    if let Some(v) = msg.view
        && let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_VIEW_ATTRIBUTE)
        && let Ok((vbase, vsize)) = map_alpc_section_into_current(v.section_id, v.view_size)
    {
        let dv = ALPC_DATA_VIEW_ATTR {
            Flags: 0,
            _pad: 0,
            SectionHandle: v.section_id as *mut c_void,
            ViewBase: vbase,
            ViewSize: vsize,
        };
        // SAFETY: per the contract.
        unsafe { capture::write(base.add(off).cast::<ALPC_DATA_VIEW_ATTR>(), dv, mode) }?;
        valid |= ALPC_MESSAGE_VIEW_ATTRIBUTE;
    }

    if let Some(ht) = msg.handle {
        let body = core::ptr::with_exposed_provenance_mut::<u8>(ht.object_body);
        if let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_HANDLE_ATTRIBUTE) {
            let kernel_handle = !capture::is_user(mode);
            let access = if ht.desired_access == 0 {
                0x001F_FFFF
            } else {
                ht.desired_access
            };
            // SAFETY: `body` carries one reference transferred from sender.
            let opened = unsafe {
                handle::open_with(
                    body,
                    access,
                    Attributes {
                        inherit: false,
                        protect_from_close: false,
                    },
                    kernel_handle,
                )
            };
            // Release the transfer reference (the new handle holds its own ref).
            // SAFETY: `body` had one reference from `capture_send_attrs`.
            unsafe { object::dereference(body) };
            if let Ok(h) = opened {
                let ha = ALPC_HANDLE_ATTR {
                    Flags: 0,
                    _pad: 0,
                    Handle: h as *mut c_void,
                    ObjectType: ht.object_type,
                    DesiredAccess: access,
                };
                // SAFETY: per the contract.
                unsafe { capture::write(base.add(off).cast::<ALPC_HANDLE_ATTR>(), ha, mode) }?;
                valid |= ALPC_MESSAGE_HANDLE_ATTRIBUTE;
            }
        } else {
            // SAFETY: `body` had one reference from `capture_send_attrs`.
            unsafe { object::dereference(body) };
        }
    }

    hdr.ValidAttributes = valid;
    // SAFETY: per the contract.
    unsafe { capture::write(attr_ptr, hdr, mode) }?;
    Ok(())
}

/// Map an ALPC port section (`section_id`) into the current process.
fn map_alpc_section_into_current(
    section_id: u64,
    req_size: usize,
) -> Result<(*mut c_void, usize), NTSTATUS> {
    let (sec_ref, sec_size) = {
        let st = STATE.read();
        let sec = st
            .sections
            .iter()
            .find(|s| s.id == section_id)
            .ok_or(STATUS_INVALID_HANDLE)?;
        // SAFETY: `sec.section` is live under `STATE`.
        let cloned = unsafe { ObRef::new(sec.section.body()) };
        (cloned, sec.size)
    };
    let map_size = if req_size == 0 {
        sec_size
    } else {
        req_size.min(sec_size)
    };
    // SAFETY: `sec_ref` is a live `SECTION_TYPE`.
    let kh = unsafe {
        handle::open_with(
            sec_ref.body(),
            0x000F_001F,
            Attributes {
                inherit: false,
                protect_from_close: false,
            },
            true,
        )
    }?;
    let mut base = core::ptr::null_mut::<c_void>();
    let mut size = map_size;
    let cur_proc = (-1isize) as *mut c_void;
    // SAFETY: kernel-mode thunk handles mode switching cleanly.
    let st = unsafe {
        crate::svc::zw::ZwMapViewOfSection(
            kh as *mut c_void,
            cur_proc,
            &raw mut base,
            0,
            0,
            core::ptr::null_mut(),
            &raw mut size,
            VIEW_UNMAP,
            0,
            PAGE_READWRITE,
        )
    };
    let _ = handle::close_for(kh, nk_ob::handles::Mode::Kernel);
    if !nt_success(st) {
        return Err(st);
    }
    Ok((base, size))
}

/// Wait until a message arrives in `port_obj`'s inbox (or `timeout` expires).
fn wait_for_inbox_message(
    port_obj: &ObRef,
    port_id: PortId,
    timeout: Option<i64>,
    alertable: bool,
    mode: i8,
) -> Result<Message, NTSTATUS> {
    let p = port_obj.body().cast::<AlpcPort>();
    let deadline = timeout.map(|due| {
        if due == 0 {
            0
        } else {
            nk_ke::wait::deadline(due, crate::ke::time::system_time())
        }
    });
    loop {
        {
            let mut st = STATE.lock();
            match st.engine.try_receive(port_id) {
                Ok(Some(msg)) => {
                    let empty = !st.engine.has_messages(port_id);
                    drop(st);
                    if empty {
                        // SAFETY: `port_obj` keeps `AlpcPort` alive.
                        unsafe { wait::KeClearEvent(&raw mut (*p).ready) };
                        // Recheck to prevent lost wakeup between drop and clear.
                        if STATE.read().engine.has_messages(port_id) {
                            // SAFETY: `port_obj` keeps `AlpcPort` alive.
                            unsafe { wait::KeSetEvent(&raw mut (*p).ready, 0, 0) };
                        }
                    }
                    return Ok(msg);
                }
                Ok(None) => {}
                Err(e) => return Err(alpc_err(e)),
            }
        }
        if timeout == Some(0) {
            return Err(STATUS_TIMEOUT);
        }
        // SAFETY: `port_obj` keeps `AlpcPort.ready` alive across wait.
        let wst = unsafe {
            wait::wait_as(
                Some((&raw mut (*p).ready).cast::<DISPATCHER_HEADER>()),
                deadline,
                mode,
                alertable,
            ) as NTSTATUS
        };
        if wst != STATUS_SUCCESS {
            return Err(wst);
        }
    }
}

// ============================================================================
// 23 NtAlpc* system services
// ============================================================================

/// `NtAlpcCreatePort`: create a listening ALPC connection port (named or unnamed).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCreatePort(
    port_handle: *mut *mut c_void,
    object_attributes: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let oa = match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(oa) => oa,
        Err(st) => return st,
    };
    let (flags, max_len) = if port_attributes.is_null() {
        (0u32, 65536usize)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(port_attributes, mode) } {
            Ok(pa) => (pa.Flags, pa.MaxMessageLength),
            Err(st) => return st,
        }
    };

    let (root, name, attrs) = match oa {
        Some(o) => (o.root, o.name.unwrap_or_default(), o.attributes),
        None => (core::ptr::null_mut(), Vec::new(), 0),
    };
    let start = match ob::resolve_namespace_root(root, name.is_empty(), mode) {
        Ok(s) => s,
        Err(st) => return st,
    };

    let port_id = {
        let mut st = STATE.lock();
        match st.engine.create_connection_port(flags, max_len) {
            Ok(id) => id,
            Err(e) => return alpc_err(e),
        }
    };

    let leaf = (!name.is_empty()).then(|| ob::leaf(&name));
    let obj = match alloc_port_object(port_id, leaf) {
        Ok(o) => o,
        Err(st) => {
            let _ = STATE.lock().engine.remove_port(port_id);
            return st;
        }
    };
    {
        let mut st = STATE.lock();
        st.ports.push((port_id, obj.body().expose_provenance()));
    }

    let (target_ref, existed) = if !name.is_empty() {
        // SAFETY: `obj` is a fresh named `ALPC_PORT_TYPE` object.
        match unsafe {
            ob::insert_named(
                start.as_ref().map(ObRef::body),
                &name,
                obj.body(),
                &object::ALPC_PORT_TYPE,
                (attrs & OBJ_PERMANENT) != 0,
                (attrs & OBJ_OPENIF) != 0,
            )
        } {
            Ok((found, true)) => {
                // SAFETY: `insert_named` returned a new reference to the existing object.
                (unsafe { ObRef::adopt(found) }, true)
            }
            Ok((_, false)) => (obj, false),
            Err(st) => return st,
        }
    } else {
        (obj, false)
    };

    let h = match open_port_handle(target_ref.body(), attrs, mode) {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    if existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    }
}

/// Common implementation for `NtAlpcConnectPort` and `NtAlpcConnectPortEx`.
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
#[allow(clippy::too_many_arguments)]
unsafe fn connect_port_common(
    port_handle: *mut *mut c_void,
    root: *mut c_void,
    name: &[u16],
    oa_attrs: u32,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    flags: u32,
    connection_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    out_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    in_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
    mode: i8,
) -> NTSTATUS {
    if name.is_empty() {
        return STATUS_OBJECT_NAME_INVALID;
    }
    let (p_flags, max_len) = if port_attributes.is_null() {
        (0u32, 0usize)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(port_attributes, mode) } {
            Ok(pa) => (pa.Flags, pa.MaxMessageLength),
            Err(st) => return st,
        }
    };
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let conn_payload = if connection_message.is_null() {
        Vec::new()
    } else {
        // SAFETY: per the contract.
        match unsafe { capture_port_message(connection_message, mode) } {
            Ok((_, p)) => p,
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    let (view_tx, _, _) = match unsafe { capture_send_attrs(out_message_attributes, mode) } {
        Ok(a) => a,
        Err(st) => return st,
    };

    // SAFETY: `parse_context` is null.
    let (conn_obj, _) = match unsafe {
        ob::open_by_name(
            root,
            name,
            oa_attrs,
            Some(&object::ALPC_PORT_TYPE),
            0,
            mode,
            core::ptr::null_mut(),
        )
    } {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `conn_obj` is a live `AlpcPort`.
    let conn_id = unsafe { (*conn_obj.body().cast::<AlpcPort>()).id };
    let (pid, tid) = current_ids();
    let waiter = WaiterEvent::new();
    let tok = WaiterEvent::token(&waiter);

    let (client_id, msg_id, ready_wake) = {
        let mut st = STATE.lock();
        let (cid, mid, wake) = match st.engine.begin_connect(
            conn_id,
            pid,
            tid,
            conn_payload,
            view_tx,
            tok,
            p_flags,
            max_len,
        ) {
            Ok(r) => r,
            Err(e) => return alpc_err(e),
        };
        st.waiters.push((tok, waiter.clone()));
        st.record_sender(mid.0, pid, tid);
        let rw = ReadyWake::prepare(&mut st, wake);
        (cid, mid, rw)
    };

    // Create the client-side `AlpcPort` object now so it is registered before
    // the server accepts and sends messages back.
    let client_obj = match alloc_port_object(client_id, None) {
        Ok(o) => o,
        Err(st) => {
            let mut lock = STATE.lock();
            lock.waiters.retain(|(t, _)| *t != tok);
            let _ = lock.engine.abandon_pending(msg_id);
            let _ = lock.engine.remove_port(client_id);
            return st;
        }
    };
    {
        let mut st = STATE.lock();
        st.ports
            .push((client_id, client_obj.body().expose_provenance()));
    }

    // Wake listening server / IOCP!
    ready_wake.fire();

    // Wait for `NtAlpcAcceptConnectPort` (or disconnect/timeout).
    let alertable = (flags & ALPC_MSGFLG_WAIT_ALERTABLE) != 0;
    let wst = waiter.wait_until(timeout_val, alertable, mode);
    let outcome = {
        let mut st = STATE.lock();
        st.waiters.retain(|(t, _)| *t != tok);
        if wst == STATUS_SUCCESS {
            st.engine.take_reply(msg_id)
        } else {
            st.engine.abandon_pending(msg_id)
        }
    };

    let Some(outcome) = outcome else {
        return if wst != STATUS_SUCCESS {
            wst
        } else {
            STATUS_PORT_DISCONNECTED
        };
    };

    match outcome {
        ReplyOutcome::Accepted { payload, view, .. } => {
            let reply_msg = Message {
                id: msg_id,
                msg_type: LPC_CONNECTION_REPLY,
                data_info_offset: 0,
                client_pid: pid,
                client_tid: tid,
                callback_id: 0,
                port_context: 0,
                message_context: 0,
                sequence: 0,
                source_port: conn_id,
                expects_reply: false,
                payload,
                view,
                handle: None,
            };
            if !connection_message.is_null() {
                // SAFETY: per the contract.
                if let Err(st) = unsafe {
                    write_port_message(connection_message, buffer_length, &reply_msg, mode)
                } {
                    return st;
                }
            }
            // SAFETY: per the contract.
            if let Err(st) = unsafe { write_recv_attrs(in_message_attributes, &reply_msg, mode) } {
                return st;
            }
            let h = match open_port_handle(client_obj.body(), oa_attrs, mode) {
                Ok(h) => h,
                Err(st) => return st,
            };
            // SAFETY: per the contract.
            if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
                let _ = handle::close_for(h, capture::handle_mode(mode));
                return st;
            }
            STATUS_SUCCESS
        }
        ReplyOutcome::Refused { payload } => {
            if !connection_message.is_null() && !payload.is_empty() {
                let msg = Message {
                    id: msg_id,
                    msg_type: LPC_CONNECTION_REPLY,
                    data_info_offset: 0,
                    client_pid: pid,
                    client_tid: tid,
                    callback_id: 0,
                    port_context: 0,
                    message_context: 0,
                    sequence: 0,
                    source_port: conn_id,
                    expects_reply: false,
                    payload,
                    view: None,
                    handle: None,
                };
                // SAFETY: best-effort copy of refusal payload.
                let _ =
                    unsafe { write_port_message(connection_message, buffer_length, &msg, mode) };
            }
            STATUS_PORT_CONNECTION_REFUSED
        }
        ReplyOutcome::Canceled => STATUS_CANCELLED,
        ReplyOutcome::Disconnected | ReplyOutcome::Replied(_) => STATUS_PORT_DISCONNECTED,
    }
}

/// `NtAlpcConnectPort` (11 args, 7 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcConnectPort(
    port_handle: *mut *mut c_void,
    port_name: *const UNICODE_STRING,
    object_attributes: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    flags: u32,
    _required_server_sid: *const c_void,
    connection_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    out_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    in_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let name = match unsafe { capture::capture_unicode_string(port_name, mode) } {
        Ok(n) => n,
        Err(st) => return st,
    };
    let (root, oa_attrs) = if object_attributes.is_null() {
        (core::ptr::null_mut(), 0)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(o)) => (o.root, o.attributes),
            Ok(None) => (core::ptr::null_mut(), 0),
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    unsafe {
        connect_port_common(
            port_handle,
            root,
            &name,
            oa_attrs,
            port_attributes,
            flags,
            connection_message,
            buffer_length,
            out_message_attributes,
            in_message_attributes,
            timeout,
            mode,
        )
    }
}

/// `NtAlpcConnectPortEx` (11 args, 7 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcConnectPortEx(
    port_handle: *mut *mut c_void,
    connection_port_oa: *const OBJECT_ATTRIBUTES,
    client_port_oa: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    flags: u32,
    _server_security_requirements: *const c_void,
    connection_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    out_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    in_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let Some(conn_oa) =
        (match unsafe { capture::capture_object_attributes(connection_port_oa, mode) } {
            Ok(o) => o,
            Err(st) => return st,
        })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let client_attrs = if client_port_oa.is_null() {
        conn_oa.attributes
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(client_port_oa, mode) } {
            Ok(Some(o)) => o.attributes,
            Ok(None) => conn_oa.attributes,
            Err(st) => return st,
        }
    };
    let name = conn_oa.name.unwrap_or_default();
    // SAFETY: per the contract.
    unsafe {
        connect_port_common(
            port_handle,
            conn_oa.root,
            &name,
            client_attrs,
            port_attributes,
            flags,
            connection_message,
            buffer_length,
            out_message_attributes,
            in_message_attributes,
            timeout,
            mode,
        )
    }
}

/// `NtAlpcAcceptConnectPort` (9 args, 5 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcAcceptConnectPort(
    port_handle: *mut *mut c_void,
    connection_port_handle: *mut c_void,
    _flags: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    port_context: *mut c_void,
    connection_request: *const PORT_MESSAGE,
    connection_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    accept_connection: u8,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_conn_obj, conn_id) = match ref_port(connection_port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    if connection_request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let (hdr, reply_payload) = match unsafe { capture_port_message(connection_request, mode) } {
        Ok(r) => r,
        Err(st) => return st,
    };
    let (p_flags, max_len) = if port_attributes.is_null() {
        (0u32, 0usize)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(port_attributes, mode) } {
            Ok(pa) => (pa.Flags, pa.MaxMessageLength),
            Err(st) => return st,
        }
    };
    let oa_attrs = if object_attributes.is_null() {
        0
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(o)) => o.attributes,
            Ok(None) => 0,
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    let (reply_view, _, _) =
        match unsafe { capture_send_attrs(connection_message_attributes, mode) } {
            Ok(a) => a,
            Err(st) => return st,
        };

    let (srv_id_opt, ready_wake) = {
        let mut st = STATE.lock();
        let (sid, wake) = match st.engine.accept_connect(
            conn_id,
            MessageId(hdr.MessageId),
            accept_connection != 0,
            port_context.addr(),
            reply_payload,
            reply_view,
            p_flags,
            max_len,
        ) {
            Ok(r) => r,
            Err(e) => return alpc_err(e),
        };
        let rw = ReadyWake::prepare(&mut st, wake);
        (sid, rw)
    };

    if let Some(srv_id) = srv_id_opt {
        let srv_obj = match alloc_port_object(srv_id, None) {
            Ok(o) => o,
            Err(st) => {
                ready_wake.fire();
                let _ = STATE.lock().engine.remove_port(srv_id);
                return st;
            }
        };
        {
            let mut st = STATE.lock();
            st.ports.push((srv_id, srv_obj.body().expose_provenance()));
        }
        let h = match open_port_handle(srv_obj.body(), oa_attrs, mode) {
            Ok(h) => h,
            Err(st) => {
                ready_wake.fire();
                return st;
            }
        };
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
            let _ = handle::close_for(h, capture::handle_mode(mode));
            ready_wake.fire();
            return st;
        }
    }

    ready_wake.fire();
    STATUS_SUCCESS
}

/// `NtAlpcSendWaitReceivePort` (8 args, 4 stack): send an optional message
/// (new request, datagram, or reply to a pending request) and/or receive the
/// reply or next incoming message on `port_handle`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcSendWaitReceivePort(
    port_handle: *mut c_void,
    flags: u32,
    send_message: *const PORT_MESSAGE,
    send_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    receive_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    receive_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let alertable = (flags & ALPC_MSGFLG_WAIT_ALERTABLE) != 0;
    let (pid, tid) = current_ids();

    // Track whether we sent a synchronous request whose reply we should wait on.
    let mut sync_wait: Option<(MessageId, Arc<WaiterEvent>, usize)> = None;

    if !send_message.is_null() {
        // SAFETY: per the contract.
        let (hdr, payload) = match unsafe { capture_port_message(send_message, mode) } {
            Ok(r) => r,
            Err(st) => return st,
        };
        // SAFETY: per the contract.
        let (view_tx, handle_tx, msg_ctx) =
            match unsafe { capture_send_attrs(send_message_attributes, mode) } {
                Ok(a) => a,
                Err(st) => return st,
            };

        let low_type = hdr.Type & 0xFF;
        let explicit_reply = low_type == LPC_REPLY || (flags & ALPC_MSGFLG_REPLY_MESSAGE) != 0;
        let is_reply = explicit_reply
            || (hdr.MessageId != 0
                && STATE
                    .read()
                    .engine
                    .is_pending_reply(port_id, MessageId(hdr.MessageId)));

        if is_reply {
            let ready_wake = {
                let mut st = STATE.lock();
                let wake = match st.engine.send_reply(
                    port_id,
                    MessageId(hdr.MessageId),
                    pid,
                    tid,
                    payload,
                    view_tx,
                    handle_tx,
                ) {
                    Ok(w) => w,
                    Err(e) => {
                        if let Some(ht) = handle_tx {
                            let body = core::ptr::with_exposed_provenance_mut::<u8>(ht.object_body);
                            // SAFETY: drop unused transfer reference.
                            unsafe { object::dereference(body) };
                        }
                        return alpc_err(e);
                    }
                };
                ReadyWake::prepare(&mut st, wake)
            };
            ready_wake.fire();
        } else {
            let expects_reply = !receive_message.is_null()
                && ((flags & ALPC_MSGFLG_SYNC_REQUEST) != 0
                    || low_type == 0
                    || low_type == LPC_REQUEST);
            let waiter = expects_reply.then(WaiterEvent::new);
            let tok = waiter.as_ref().map_or(0, WaiterEvent::token);

            let (msg_id, ready_wake) = {
                let mut st = STATE.lock();
                let (mid, wake) = match st.engine.send_message(
                    port_id,
                    hdr.Type,
                    hdr.DataInfoOffset,
                    pid,
                    tid,
                    msg_ctx,
                    payload,
                    view_tx,
                    handle_tx,
                    expects_reply,
                    tok,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        if let Some(ht) = handle_tx {
                            let body = core::ptr::with_exposed_provenance_mut::<u8>(ht.object_body);
                            // SAFETY: drop unused transfer reference.
                            unsafe { object::dereference(body) };
                        }
                        return alpc_err(e);
                    }
                };
                st.record_sender(mid.0, pid, tid);
                if let Some(ref w) = waiter {
                    st.waiters.push((tok, w.clone()));
                }
                let rw = ReadyWake::prepare(&mut st, wake);
                (mid, rw)
            };
            ready_wake.fire();
            if let Some(w) = waiter {
                sync_wait = Some((msg_id, w, tok));
            }
        }
    }

    if receive_message.is_null() {
        return STATUS_SUCCESS;
    }

    // Receive path: either wait for our synchronous reply, or dequeue the next
    // message from `port_id`'s inbox.
    let delivered = if let Some((msg_id, waiter, tok)) = sync_wait {
        let wst = waiter.wait_until(timeout_val, alertable, mode);
        let outcome = {
            let mut st = STATE.lock();
            st.waiters.retain(|(t, _)| *t != tok);
            if wst == STATUS_SUCCESS {
                st.engine.take_reply(msg_id)
            } else {
                st.engine.abandon_pending(msg_id)
            }
        };
        match outcome {
            Some(ReplyOutcome::Replied(msg)) => msg,
            Some(ReplyOutcome::Canceled) => return STATUS_CANCELLED,
            Some(ReplyOutcome::Disconnected) => return STATUS_PORT_DISCONNECTED,
            Some(_) => return STATUS_PORT_DISCONNECTED,
            None => {
                return if wst != STATUS_SUCCESS {
                    wst
                } else {
                    STATUS_PORT_DISCONNECTED
                };
            }
        }
    } else {
        match wait_for_inbox_message(&port_obj, port_id, timeout_val, alertable, mode) {
            Ok(msg) => msg,
            Err(st) => return st,
        }
    };

    // SAFETY: per the contract.
    if let Err(st) = unsafe { write_port_message(receive_message, buffer_length, &delivered, mode) }
    {
        return st;
    }
    // SAFETY: per the contract.
    if let Err(st) = unsafe { write_recv_attrs(receive_message_attributes, &delivered, mode) } {
        return st;
    }
    STATUS_SUCCESS
}

/// `NtAlpcDisconnectPort`: disconnect an ALPC port and notify peers/waiters.
pub extern "C" fn NtAlpcDisconnectPort(port_handle: *mut c_void, _flags: u32) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let wakes = {
        let mut st = STATE.lock();
        let ws = st.engine.disconnect(port_id);
        ws.into_iter()
            .map(|w| ReadyWake::prepare(&mut st, w))
            .collect::<Vec<_>>()
    };
    for rw in wakes {
        rw.fire();
    }
    STATUS_SUCCESS
}

/// `NtAlpcCancelMessage`: cancel a pending message named in `message_context`.
///
/// # Safety
/// `message_context` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCancelMessage(
    port_handle: *mut c_void,
    _flags: u32,
    message_context: *mut ALPC_CONTEXT_ATTR,
) -> NTSTATUS {
    let mode = capture::mode();
    if ref_port(port_handle, mode).is_err() {
        return STATUS_INVALID_PORT_HANDLE;
    }
    if message_context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let ctx = match unsafe { capture::read(message_context, mode) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let rw = {
        let mut st = STATE.lock();
        match st.engine.cancel_message(MessageId(ctx.MessageId)) {
            Ok(w) => ReadyWake::prepare(&mut st, w),
            Err(e) => return alpc_err(e),
        }
    };
    rw.fire();
    STATUS_SUCCESS
}

/// `NtAlpcSetInformation`: configure an ALPC port (notably
/// `AlpcAssociateCompletionPortInformation` for `ntdll!TpAllocAlpcCompletion`).
///
/// # Safety
/// `port_information` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcSetInformation(
    port_handle: *mut c_void,
    port_information_class: u32,
    port_information: *const c_void,
    length: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    match port_information_class {
        ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION => {
            if (length as usize) < size_of::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>()
                || port_information.is_null()
            {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let info = match unsafe {
                capture::read(
                    port_information.cast::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>(),
                    mode,
                )
            } {
                Ok(i) => i,
                Err(st) => return st,
            };
            let new_iocp = if info.CompletionPort.is_null() {
                None
            } else {
                let (iocp_ref, _) = match handle::reference_for(
                    info.CompletionPort as u64,
                    Some(&raw const object::IO_COMPLETION_TYPE),
                    0,
                    capture::handle_mode(mode),
                ) {
                    Ok(r) => r,
                    Err(st) => return st,
                };
                Some((
                    iocp_ref.into_raw().expose_provenance(),
                    info.CompletionKey.addr(),
                ))
            };

            let p = port_obj.body().cast::<AlpcPort>();
            let new_ptr = new_iocp.map_or(0, |(ptr, _)| ptr);
            let old_ptr = {
                let mut st = STATE.lock();
                if let Err(e) = st.engine.associate_iocp(port_id, new_iocp) {
                    drop(st);
                    if new_ptr != 0 {
                        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(new_ptr);
                        // SAFETY: drop unused IOCP reference.
                        unsafe { object::dereference(ptr) };
                    }
                    return alpc_err(e);
                }
                // SAFETY: `port_obj` keeps `AlpcPort` alive.
                unsafe { (*p).iocp_ref.swap(new_ptr, Ordering::AcqRel) }
            };
            if old_ptr != 0 {
                let ptr = core::ptr::with_exposed_provenance_mut::<u8>(old_ptr);
                // SAFETY: `iocp_ref` held one reference to the prior IOCP.
                unsafe { object::dereference(ptr) };
            }
            // If messages are already queued, immediately notify the newly associated IOCP.
            if let Some((iocp_ptr, key)) = new_iocp
                && STATE.read().engine.has_messages(port_id)
            {
                let ptr = core::ptr::with_exposed_provenance_mut::<u8>(iocp_ptr);
                // SAFETY: `iocp_ref` holds a live reference while port is alive.
                let _ = unsafe { completion::post(ptr, key, 0, STATUS_SUCCESS, 0) };
            }
            STATUS_SUCCESS
        }
        ALPC_BASIC_INFORMATION_CLASS
        | ALPC_PORT_INFORMATION_CLASS_ATTR
        | ALPC_REGISTER_COMPLETION_LIST_INFORMATION
        | ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION
        | ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT
        | ALPC_REGISTER_COMPLETION_LIST_WORKER_THREAD
        | ALPC_DISABLE_COMPLETION_LIST_INFORMATION => STATUS_SUCCESS,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtAlpcQueryInformation` (5 args, 1 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcQueryInformation(
    port_handle: *mut c_void,
    port_information_class: u32,
    port_information: *mut c_void,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let (flags, seq, ctx, max_len) = match STATE.read().engine.basic_info(port_id) {
        Ok(i) => i,
        Err(e) => return alpc_err(e),
    };
    match port_information_class {
        ALPC_BASIC_INFORMATION_CLASS => {
            let needed = size_of::<ALPC_BASIC_INFORMATION>() as u32;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if length < needed || port_information.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = ALPC_BASIC_INFORMATION {
                Flags: flags,
                SequenceNo: seq,
                PortContext: core::ptr::with_exposed_provenance_mut(ctx),
            };
            // SAFETY: per the contract.
            match unsafe {
                capture::write(
                    port_information.cast::<ALPC_BASIC_INFORMATION>(),
                    info,
                    mode,
                )
            } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        ALPC_MAX_ALLOWED_MESSAGE_LENGTH_INFORMATION => {
            let needed = size_of::<usize>() as u32;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if length < needed || port_information.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            match unsafe { capture::write(port_information.cast::<usize>(), max_len, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        ALPC_SERVER_INFORMATION_CLASS => {
            if length < 16 || port_information.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: `port_obj` is a live `AlpcPort`.
            let owner_pid = unsafe { (*port_obj.body().cast::<AlpcPort>()).owner_pid };
            let mut buf = [0u8; 24];
            buf[8..16].copy_from_slice(&(owner_pid as u64).to_le_bytes());
            let copy_len = (length as usize).min(buf.len());
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, copy_len as u32, mode) };
            }
            // SAFETY: per the contract.
            match unsafe {
                capture::copy_to_caller(port_information.cast(), &buf[..copy_len], mode)
            } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtAlpcQueryInformationMessage` (6 args, 2 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcQueryInformationMessage(
    port_handle: *mut c_void,
    port_message: *const PORT_MESSAGE,
    message_information_class: u32,
    message_information: *mut c_void,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    if ref_port(port_handle, mode).is_err() {
        return STATUS_INVALID_PORT_HANDLE;
    }
    if port_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    match message_information_class {
        ALPC_MESSAGE_TOKEN_MODIFIED_ID_INFORMATION => {
            let needed = 8u32;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if length < needed || message_information.is_null() {
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: per the contract.
            match unsafe { capture::write(message_information.cast::<u64>(), 1u64, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        ALPC_MESSAGE_SID_INFORMATION => {
            // LocalSystem SID (`S-1-5-18`, 12 bytes).
            let sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, sid.len() as u32, mode) };
            }
            if (length as usize) < sid.len() || message_information.is_null() {
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: per the contract.
            match unsafe { capture::copy_to_caller(message_information.cast(), &sid, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtAlpcCreatePortSection` (6 args, 2 stack): allocate a pagefile-backed
/// section bound to `port_handle`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCreatePortSection(
    port_handle: *mut c_void,
    _flags: u32,
    section_handle: *mut c_void,
    section_size: usize,
    alpc_section_handle: *mut *mut c_void,
    actual_section_size: *mut usize,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let size = (section_size.max(4096) + 4095) & !4095;
    let sec_ref = if !section_handle.is_null() {
        match handle::reference_for(
            section_handle as u64,
            Some(&raw const object::SECTION_TYPE),
            0,
            capture::handle_mode(mode),
        ) {
            Ok((r, _)) => r,
            Err(st) => return st,
        }
    } else {
        match view::create_pagefile_section(size as u64, PAGE_READWRITE, true) {
            Ok(r) => r,
            Err(st) => return st,
        }
    };

    let sec_id = {
        let mut st = STATE.lock();
        let id = st.next_section_id;
        st.next_section_id = st.next_section_id.wrapping_add(1).max(1);
        st.sections.push(AlpcSection {
            id,
            port_id,
            section: SendRef::from_obref(sec_ref),
            size,
        });
        id
    };

    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(alpc_section_handle, sec_id as *mut c_void, mode) } {
        return st;
    }
    if !actual_section_size.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(actual_section_size, size, mode) } {
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtAlpcDeletePortSection`: destroy an ALPC port section created by
/// `NtAlpcCreatePortSection`.
pub extern "C" fn NtAlpcDeletePortSection(
    port_handle: *mut c_void,
    _flags: u32,
    section_handle: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let sec_id = section_handle as u64;
    let removed = {
        let mut st = STATE.lock();
        st.sections
            .iter()
            .position(|s| s.id == sec_id && s.port_id == port_id)
            .map(|pos| st.sections.remove(pos))
    };
    if removed.is_some() {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_FOUND
    }
}

/// `NtAlpcCreateSectionView`: map a view of an ALPC port section into the
/// current process and fill `view_attributes`.
///
/// # Safety
/// `view_attributes` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCreateSectionView(
    port_handle: *mut c_void,
    _flags: u32,
    view_attributes: *mut ALPC_DATA_VIEW_ATTR,
) -> NTSTATUS {
    let mode = capture::mode();
    if ref_port(port_handle, mode).is_err() {
        return STATUS_INVALID_PORT_HANDLE;
    }
    if view_attributes.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let mut attr = match unsafe { capture::read(view_attributes, mode) } {
        Ok(a) => a,
        Err(st) => return st,
    };
    let (base, size) = match map_alpc_section_into_current(attr.SectionHandle as u64, attr.ViewSize)
    {
        Ok(r) => r,
        Err(st) => return st,
    };
    attr.ViewBase = base;
    attr.ViewSize = size;
    // SAFETY: per the contract.
    match unsafe { capture::write(view_attributes, attr, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtAlpcDeleteSectionView`: unmap a view previously created by
/// `NtAlpcCreateSectionView`.
pub extern "C" fn NtAlpcDeleteSectionView(
    port_handle: *mut c_void,
    _flags: u32,
    view_base: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    if ref_port(port_handle, mode).is_err() {
        return STATUS_INVALID_PORT_HANDLE;
    }
    if view_base.is_null() {
        return STATUS_SUCCESS;
    }
    crate::svc::zw::ZwUnmapViewOfSection((-1isize) as *mut c_void, view_base)
}

/// `NtAlpcCreateResourceReserve`: reserve a message resource slot on `port_handle`.
///
/// # Safety
/// `resource_id` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCreateResourceReserve(
    port_handle: *mut c_void,
    _flags: u32,
    message_size: usize,
    resource_id: *mut *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let id = {
        let mut st = STATE.lock();
        let id = st.next_reserve_id;
        st.next_reserve_id = st.next_reserve_id.wrapping_add(1).max(1);
        st.reserves.push((id, port_id, message_size));
        id
    };
    if !resource_id.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(resource_id, id as *mut c_void, mode) } {
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtAlpcDeleteResourceReserve`: release a resource reserve created by
/// `NtAlpcCreateResourceReserve`.
pub extern "C" fn NtAlpcDeleteResourceReserve(
    port_handle: *mut c_void,
    _flags: u32,
    resource_id: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let rid = resource_id.addr();
    let mut st = STATE.lock();
    st.reserves
        .retain(|&(id, pid, _)| !(id == rid && pid == port_id));
    STATUS_SUCCESS
}

/// `NtAlpcCreateSecurityContext`: capture the caller's token as an ALPC
/// security context handle.
///
/// # Safety
/// `security_attribute` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCreateSecurityContext(
    port_handle: *mut c_void,
    _flags: u32,
    security_attribute: *mut ALPC_SECURITY_ATTR,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    if security_attribute.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let mut attr = match unsafe { capture::read(security_attribute, mode) } {
        Ok(a) => a,
        Err(st) => return st,
    };
    // Reference current process primary token.
    // SAFETY: current process is live.
    let tok_ptr =
        unsafe { ps::process::PsReferencePrimaryToken(ps::process::PsGetCurrentProcess()) };
    let tok_ref = if tok_ptr.is_null() {
        None
    } else {
        // SAFETY: `PsReferencePrimaryToken` returned a referenced token.
        Some(unsafe { ObRef::adopt(tok_ptr.cast()) })
    };
    let ctx_id = {
        let mut st = STATE.lock();
        let id = st.next_sec_id;
        st.next_sec_id = st.next_sec_id.wrapping_add(1).max(1);
        st.sec_ctxs.push(SecCtx {
            handle: id,
            port_id,
            _token: tok_ref.map(SendRef::from_obref),
        });
        id
    };
    attr.ContextHandle = ctx_id;
    // SAFETY: per the contract.
    match unsafe { capture::write(security_attribute, attr, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtAlpcDeleteSecurityContext`: delete an ALPC security context.
pub extern "C" fn NtAlpcDeleteSecurityContext(
    port_handle: *mut c_void,
    _flags: u32,
    context_handle: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let cid = context_handle.addr();
    let mut st = STATE.lock();
    st.sec_ctxs
        .retain(|c| !(c.handle == cid && c.port_id == port_id));
    STATUS_SUCCESS
}

/// `NtAlpcRevokeSecurityContext`: revoke an ALPC security context.
pub extern "C" fn NtAlpcRevokeSecurityContext(
    port_handle: *mut c_void,
    flags: u32,
    context_handle: *mut c_void,
) -> NTSTATUS {
    NtAlpcDeleteSecurityContext(port_handle, flags, context_handle)
}

/// `NtAlpcImpersonateClientOfPort`: impersonate the sender of `message`.
///
/// # Safety
/// `message` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcImpersonateClientOfPort(
    port_handle: *mut c_void,
    message: *const PORT_MESSAGE,
    _flags: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    if ref_port(port_handle, mode).is_err() {
        return STATUS_INVALID_PORT_HANDLE;
    }
    if message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let hdr = match unsafe { capture::read(message, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let sender_pid = STATE
        .read()
        .lookup_sender(hdr.MessageId)
        .map(|(pid, _)| pid)
        .unwrap_or(hdr.ClientId.UniqueProcess.addr());
    let mut proc_ptr = core::ptr::null_mut::<c_void>();
    // SAFETY: `proc_ptr` is writable.
    let st = unsafe {
        ps::cid::PsLookupProcessByProcessId(
            core::ptr::with_exposed_provenance_mut(sender_pid),
            &raw mut proc_ptr,
        )
    };
    if !nt_success(st) || proc_ptr.is_null() {
        return STATUS_SUCCESS;
    }
    // SAFETY: `proc_ptr` is a live referenced `EPROCESS`.
    let tok = unsafe { ps::process::PsReferencePrimaryToken(proc_ptr) };
    // SAFETY: drop process reference.
    unsafe { object::dereference(proc_ptr.cast()) };
    if !tok.is_null() {
        // SAFETY: current thread and `tok` are live; `PsImpersonateClient` takes its own ref.
        let _ = unsafe {
            crate::se::impersonate::PsImpersonateClient(
                ps::KeGetCurrentThread(),
                tok,
                0,
                0,
                2, // SecurityImpersonation
            )
        };
        // SAFETY: drop `PsReferencePrimaryToken` ref.
        unsafe { object::dereference(tok.cast()) };
    }
    STATUS_SUCCESS
}

/// `NtAlpcImpersonateClientContainerOfPort`: impersonate the client container
/// (delegates to client impersonation in NK's single host silo).
///
/// # Safety
/// `message` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcImpersonateClientContainerOfPort(
    port_handle: *mut c_void,
    message: *const PORT_MESSAGE,
    flags: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { NtAlpcImpersonateClientOfPort(port_handle, message, flags) }
}

/// `NtAlpcOpenSenderProcess` (6 args, 2 stack): open a handle to the process
/// that sent `port_message`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcOpenSenderProcess(
    process_handle: *mut *mut c_void,
    port_handle: *mut c_void,
    port_message: *const PORT_MESSAGE,
    _flags: u32,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    if ref_port(port_handle, mode).is_err() {
        return STATUS_INVALID_PORT_HANDLE;
    }
    if port_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let hdr = match unsafe { capture::read(port_message, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let pid = STATE
        .read()
        .lookup_sender(hdr.MessageId)
        .map(|(p, _)| p)
        .unwrap_or(hdr.ClientId.UniqueProcess.addr());
    let _ = object_attributes;
    let mut proc_ptr = core::ptr::null_mut::<c_void>();
    // SAFETY: `proc_ptr` is writable.
    let st = unsafe {
        ps::cid::PsLookupProcessByProcessId(
            core::ptr::with_exposed_provenance_mut(pid),
            &raw mut proc_ptr,
        )
    };
    if !nt_success(st) {
        return st;
    }
    // SAFETY: `proc_ptr` is a live referenced `EPROCESS`.
    let held = unsafe { ObRef::adopt(proc_ptr.cast()) };
    let kernel_handle = !capture::is_user(mode);
    // SAFETY: `held` keeps `EPROCESS` alive.
    let h = match unsafe {
        handle::open_with(
            held.body(),
            desired_access,
            Attributes {
                inherit: false,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(process_handle, h as *mut c_void, mode) } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// `NtAlpcOpenSenderThread` (6 args, 2 stack): open a handle to the thread
/// that sent `port_message`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcOpenSenderThread(
    thread_handle: *mut *mut c_void,
    port_handle: *mut c_void,
    port_message: *const PORT_MESSAGE,
    _flags: u32,
    desired_access: u32,
    _object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    if ref_port(port_handle, mode).is_err() {
        return STATUS_INVALID_PORT_HANDLE;
    }
    if port_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let hdr = match unsafe { capture::read(port_message, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let tid = STATE
        .read()
        .lookup_sender(hdr.MessageId)
        .map(|(_, t)| t)
        .unwrap_or(hdr.ClientId.UniqueThread.addr());
    let mut thr_ptr = core::ptr::null_mut::<c_void>();
    // SAFETY: `thr_ptr` is writable.
    let st = unsafe {
        ps::cid::PsLookupThreadByThreadId(
            core::ptr::with_exposed_provenance_mut(tid),
            &raw mut thr_ptr,
        )
    };
    if !nt_success(st) {
        return st;
    }
    // SAFETY: `thr_ptr` is a live referenced `ETHREAD`.
    let held = unsafe { ObRef::adopt(thr_ptr.cast()) };
    let kernel_handle = !capture::is_user(mode);
    // SAFETY: `held` keeps `ETHREAD` alive.
    let h = match unsafe {
        handle::open_with(
            held.body(),
            desired_access,
            Attributes {
                inherit: false,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(thread_handle, h as *mut c_void, mode) } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

// ============================================================================
// Legacy LPC syscalls (mapped directly onto ALPC, as Windows 10 does)
// ============================================================================

/// `NtConnectPort` (8 args, 4 stack): legacy LPC connection (used by `smss.exe`
/// and `ntdll!RtlConnectToSm`).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtConnectPort(
    port_handle: *mut *mut c_void,
    port_name: *const UNICODE_STRING,
    _security_qos: *const SECURITY_QUALITY_OF_SERVICE,
    _client_view: *mut PORT_VIEW,
    _server_view: *mut REMOTE_PORT_VIEW,
    max_message_length: *mut u32,
    connection_information: *mut u8,
    connection_information_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let name = match unsafe { capture::capture_unicode_string(port_name, mode) } {
        Ok(n) => n,
        Err(st) => return st,
    };
    let conn_len = if connection_information.is_null() || connection_information_length.is_null() {
        0usize
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(connection_information_length, mode) } {
            Ok(n) => (n as usize).min(MAX_INLINE_MSG),
            Err(st) => return st,
        }
    };
    let conn_payload = if conn_len > 0 {
        // SAFETY: per the contract.
        match unsafe { capture::capture_bytes(connection_information, conn_len, mode) } {
            Ok(b) => b,
            Err(st) => return st,
        }
    } else {
        Vec::new()
    };

    // Resolve target connection port.
    // SAFETY: `parse_context` is null.
    let (conn_obj, _) = match unsafe {
        ob::open_by_name(
            core::ptr::null_mut(),
            &name,
            0,
            Some(&object::ALPC_PORT_TYPE),
            0,
            mode,
            core::ptr::null_mut(),
        )
    } {
        Ok(f) => f,
        Err(st) => return st,
    };
    // SAFETY: `conn_obj` is a live `AlpcPort`.
    let conn_id = unsafe { (*conn_obj.body().cast::<AlpcPort>()).id };
    let (pid, tid) = current_ids();
    let waiter = WaiterEvent::new();
    let tok = WaiterEvent::token(&waiter);

    let (client_id, msg_id, ready_wake) = {
        let mut st = STATE.lock();
        let (cid, mid, wake) =
            match st
                .engine
                .begin_connect(conn_id, pid, tid, conn_payload, None, tok, 0, 0)
            {
                Ok(r) => r,
                Err(e) => return alpc_err(e),
            };
        st.waiters.push((tok, waiter.clone()));
        st.record_sender(mid.0, pid, tid);
        let rw = ReadyWake::prepare(&mut st, wake);
        (cid, mid, rw)
    };

    let client_obj = match alloc_port_object(client_id, None) {
        Ok(o) => o,
        Err(st) => {
            let mut lock = STATE.lock();
            lock.waiters.retain(|(t, _)| *t != tok);
            let _ = lock.engine.abandon_pending(msg_id);
            let _ = lock.engine.remove_port(client_id);
            return st;
        }
    };
    {
        let mut st = STATE.lock();
        st.ports
            .push((client_id, client_obj.body().expose_provenance()));
    }

    ready_wake.fire();
    let wst = waiter.wait_until(None, false, mode);
    let outcome = {
        let mut st = STATE.lock();
        st.waiters.retain(|(t, _)| *t != tok);
        if wst == STATUS_SUCCESS {
            st.engine.take_reply(msg_id)
        } else {
            st.engine.abandon_pending(msg_id)
        }
    };

    match outcome {
        Some(ReplyOutcome::Accepted { payload, .. }) => {
            if !connection_information.is_null() && !connection_information_length.is_null() {
                let copy = payload.len().min(conn_len);
                if copy > 0 {
                    // SAFETY: per the contract.
                    let _ = unsafe {
                        capture::copy_to_caller(connection_information, &payload[..copy], mode)
                    };
                }
                // SAFETY: per the contract.
                let _ = unsafe {
                    capture::write(connection_information_length, payload.len() as u32, mode)
                };
            }
            if !max_message_length.is_null() {
                let max_l = STATE
                    .read()
                    .engine
                    .basic_info(client_id)
                    .map(|i| i.3.min(u32::MAX as usize) as u32)
                    .unwrap_or(4096);
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(max_message_length, max_l, mode) };
            }
            let h = match open_port_handle(client_obj.body(), 0, mode) {
                Ok(h) => h,
                Err(st) => return st,
            };
            // SAFETY: per the contract.
            if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
                let _ = handle::close_for(h, capture::handle_mode(mode));
                return st;
            }
            STATUS_SUCCESS
        }
        Some(ReplyOutcome::Refused { .. }) => STATUS_PORT_CONNECTION_REFUSED,
        Some(ReplyOutcome::Canceled) => STATUS_CANCELLED,
        _ => STATUS_PORT_DISCONNECTED,
    }
}

/// `NtRequestWaitReplyPort` (3 args): legacy synchronous LPC request/reply.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtRequestWaitReplyPort(
    port_handle: *mut c_void,
    request_message: *const PORT_MESSAGE,
    reply_message: *mut PORT_MESSAGE,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtAlpcSendWaitReceivePort(
            port_handle,
            ALPC_MSGFLG_SYNC_REQUEST | ALPC_MSGFLG_LPC_MODE,
            request_message,
            core::ptr::null_mut(),
            reply_message,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null(),
        )
    }
}

/// `NtReplyWaitReceivePort` (4 args): legacy LPC server loop.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtReplyWaitReceivePort(
    port_handle: *mut c_void,
    port_context: *mut *mut c_void,
    reply_message: *const PORT_MESSAGE,
    receive_message: *mut PORT_MESSAGE,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtReplyWaitReceivePortEx(
            port_handle,
            port_context,
            reply_message,
            receive_message,
            core::ptr::null(),
        )
    }
}

/// `NtReplyWaitReceivePortEx` (5 args, 1 stack): legacy LPC server loop with
/// optional timeout.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtReplyWaitReceivePortEx(
    port_handle: *mut c_void,
    port_context: *mut *mut c_void,
    reply_message: *const PORT_MESSAGE,
    receive_message: *mut PORT_MESSAGE,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    if !reply_message.is_null() {
        // SAFETY: per the contract.
        let (hdr, payload) = match unsafe { capture_port_message(reply_message, mode) } {
            Ok(r) => r,
            Err(st) => return st,
        };
        let (pid, tid) = current_ids();
        let rw = {
            let mut st = STATE.lock();
            match st.engine.send_reply(
                port_id,
                MessageId(hdr.MessageId),
                pid,
                tid,
                payload,
                None,
                None,
            ) {
                Ok(w) => ReadyWake::prepare(&mut st, w),
                Err(e) => return alpc_err(e),
            }
        };
        rw.fire();
    }
    if receive_message.is_null() {
        return STATUS_SUCCESS;
    }
    let msg = match wait_for_inbox_message(&port_obj, port_id, timeout_val, false, mode) {
        Ok(m) => m,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let written = unsafe { write_port_message(receive_message, core::ptr::null_mut(), &msg, mode) };
    if let Err(st) = written {
        return st;
    }
    if !port_context.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe {
            capture::write(
                port_context,
                core::ptr::with_exposed_provenance_mut(msg.port_context),
                mode,
            )
        };
    }
    STATUS_SUCCESS
}

/// `NtAcceptConnectPort` (6 args, 2 stack): legacy LPC connection accept.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAcceptConnectPort(
    port_handle: *mut *mut c_void,
    port_context: *mut c_void,
    connection_request: *const PORT_MESSAGE,
    accept_connection: u8,
    _server_view: *mut PORT_VIEW,
    _client_view: *mut REMOTE_PORT_VIEW,
) -> NTSTATUS {
    let mode = capture::mode();
    if connection_request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let (hdr, reply_payload) = match unsafe { capture_port_message(connection_request, mode) } {
        Ok(r) => r,
        Err(st) => return st,
    };
    // Legacy `NtAcceptConnectPort` does not take the connection port handle;
    // search all live connection ports for `MessageId`.
    let mut result = Err(AlpcError::ReplyMismatch);
    let mut ready_wake = None;
    {
        let mut st = STATE.lock();
        let port_ids: Vec<PortId> = st.ports.iter().map(|&(pid, _)| pid).collect();
        for cid in port_ids {
            match st.engine.accept_connect(
                cid,
                MessageId(hdr.MessageId),
                accept_connection != 0,
                port_context.addr(),
                reply_payload.clone(),
                None,
                0,
                0,
            ) {
                Ok((srv, wake)) => {
                    ready_wake = Some(ReadyWake::prepare(&mut st, wake));
                    result = Ok(srv);
                    break;
                }
                Err(AlpcError::ReplyMismatch) => continue,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
    }
    let srv_opt = match result {
        Ok(s) => s,
        Err(e) => return alpc_err(e),
    };
    if let Some(srv_id) = srv_opt {
        let srv_obj = match alloc_port_object(srv_id, None) {
            Ok(o) => o,
            Err(st) => {
                if let Some(rw) = ready_wake {
                    rw.fire();
                }
                let _ = STATE.lock().engine.remove_port(srv_id);
                return st;
            }
        };
        {
            let mut st = STATE.lock();
            st.ports.push((srv_id, srv_obj.body().expose_provenance()));
        }
        let h = match open_port_handle(srv_obj.body(), 0, mode) {
            Ok(h) => h,
            Err(st) => {
                if let Some(rw) = ready_wake {
                    rw.fire();
                }
                return st;
            }
        };
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
            let _ = handle::close_for(h, capture::handle_mode(mode));
            if let Some(rw) = ready_wake {
                rw.fire();
            }
            return st;
        }
    }
    if let Some(rw) = ready_wake {
        rw.fire();
    }
    STATUS_SUCCESS
}

/// `NtCompleteConnectPort` (1 arg): legacy LPC completion (no-op once
/// `NtAcceptConnectPort` has woken the client).
pub extern "C" fn NtCompleteConnectPort(port_handle: *mut c_void) -> NTSTATUS {
    let mode = capture::mode();
    match ref_port(port_handle, mode) {
        Ok(_) => STATUS_SUCCESS,
        Err(st) => st,
    }
}
