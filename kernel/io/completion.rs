//! I/O Completion Ports (`IO_COMPLETION_TYPE`): FIFO packet queues supporting
//! `NtCreateIoCompletion`, `NtOpenIoCompletion`, `NtSetIoCompletion(Ex)`,
//! `NtQueryIoCompletion`, and `NtRemoveIoCompletion(Ex)`.

#![allow(non_snake_case)]

use crate::ke::spinlock::{Rank, SpinLock};
use crate::ke::wait;
use crate::ob::{self, handle, object};
use crate::svc::capture;
use alloc::collections::VecDeque;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::io::IO_STATUS_BLOCK;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::{OBJ_INHERIT, OBJ_OPENIF, OBJ_PERMANENT, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_ob::handles::Attributes;

pub const IO_COMPLETION_QUERY_STATE: u32 = 0x0001;
pub const IO_COMPLETION_MODIFY_STATE: u32 = 0x0002;

/// `FILE_IO_COMPLETION_INFORMATION` (32 bytes): one entry returned by
/// `NtRemoveIoCompletionEx` and `NtWaitForWorkViaWorkerFactory`.
///
/// The 4-byte padding after `status` (matching `IO_STATUS_BLOCK`) is an
/// explicit zeroed field so every byte of the struct is initialized and no
/// uninitialized padding bytes can ever be read or copied to user mode.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileIoCompletionInformation {
    pub key_context: *mut c_void,
    pub apc_context: *mut c_void,
    pub status: NTSTATUS,
    pub _pad: u32,
    pub information: usize,
}

const _: () = {
    assert!(core::mem::size_of::<FileIoCompletionInformation>() == 32);
    assert!(core::mem::offset_of!(FileIoCompletionInformation, key_context) == 0);
    assert!(core::mem::offset_of!(FileIoCompletionInformation, apc_context) == 8);
    assert!(core::mem::offset_of!(FileIoCompletionInformation, status) == 16);
    assert!(core::mem::offset_of!(FileIoCompletionInformation, _pad) == 20);
    assert!(core::mem::offset_of!(FileIoCompletionInformation, information) == 24);
};

impl FileIoCompletionInformation {
    pub const ZERO: Self = Self {
        key_context: core::ptr::null_mut(),
        apc_context: core::ptr::null_mut(),
        status: 0,
        _pad: 0,
        information: 0,
    };
}

const TAG_MINI_PACKET: u32 = u32::from_le_bytes(*b"IoMp");
const IO_MINI_COMPLETION_PACKET_TYPE: u32 = 4;

/// One queued completion packet.
#[derive(Clone, Copy)]
pub struct Packet {
    pub key: usize,
    pub apc_context: usize,
    pub status: NTSTATUS,
    pub information: usize,
    pub mini_packet: usize,
}

/// Complete or release an optional `IO_MINI_COMPLETION_PACKET_USER` outside
/// the completion queue lock.
///
/// # Safety
/// `mini_packet` is either 0 or a live `IO_MINI_COMPLETION_PACKET_USER` pointer
/// passed to `IoSetIoCompletionEx`.
unsafe fn finish_mini_packet(mini_packet: usize) {
    if mini_packet == 0 {
        return;
    }
    let mp = core::ptr::with_exposed_provenance_mut::<nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER>(
        mini_packet,
    );
    // SAFETY: per the contract.
    unsafe {
        let cb = (*mp).MiniPacketCallback;
        let ctx = (*mp).Context;
        let alloc = (*mp).Allocated;
        if let Some(callback) = cb {
            callback(mp, ctx);
        } else if alloc != 0 {
            let _ = crate::mm::pool::free(mp.cast());
        }
    }
}

/// Inner queue and optional bound `WORKER_FACTORY_TYPE` pointer protected by
/// `IoCompletion.queue` (`Rank::IoCompletion`).
struct QueueState {
    packets: VecDeque<Packet>,
    /// Raw address of a bound `WorkerFactory` body (`0` if unbound). Cleared
    /// in `wf_deleted` before the `WorkerFactory` drops its `iocp: ObRef`.
    worker_factory: usize,
}

/// Body of an `IO_COMPLETION_TYPE` object.
#[repr(C)]
pub struct IoCompletion {
    /// Signaled whenever `queue` is non-empty (`NotificationEvent`).
    ready: KEVENT,
    queue: SpinLock<QueueState>,
    concurrency: u32,
}

// SAFETY: `IO_COMPLETION_TYPE` bodies are `IoCompletion` initialized before publication.
unsafe impl object::TypedBody for IoCompletion {
    const TYPE: &'static object::ObjectType = &object::IO_COMPLETION_TYPE;
}

/// `IO_COMPLETION_TYPE`'s delete procedure.
///
/// # Safety
/// `body` is a live `IoCompletion` object with zero remaining references.
pub unsafe extern "C" fn deleted(body: *mut c_void) {
    let iocp = body.cast::<IoCompletion>();
    // SAFETY: per the contract; exclusive access during deletion.
    unsafe {
        let drained: alloc::vec::Vec<Packet> = (*iocp).queue.lock().packets.drain(..).collect();
        for pkt in drained {
            finish_mini_packet(pkt.mini_packet);
        }
        core::ptr::drop_in_place(iocp);
    }
}

/// Initialize a freshly allocated `IoCompletion` body.
///
/// # Safety
/// `iocp` points to zeroed storage of at least `size_of::<IoCompletion>()` bytes.
unsafe fn init_body(iocp: *mut IoCompletion, concurrency: u32) {
    // SAFETY: per the contract.
    unsafe {
        wait::KeInitializeEvent(&raw mut (*iocp).ready, 0 /* NotificationEvent */, 0);
        (&raw mut (*iocp).queue).write(SpinLock::new(
            Rank::IoCompletion,
            QueueState {
                packets: VecDeque::new(),
                worker_factory: 0,
            },
        ));
        (&raw mut (*iocp).concurrency).write(concurrency);
    }
}

/// Bind `wf` (`WORKER_FACTORY_TYPE`) to receive packet arrival
/// notifications whenever a completion packet is posted to `iocp`.
///
/// # Safety
/// `iocp` is a live `IO_COMPLETION_TYPE` object and `wf` is a live
/// `WORKER_FACTORY_TYPE` object that calls [`unbind_worker_factory`] in its
/// delete procedure before dropping its reference to `iocp`.
pub unsafe fn bind_worker_factory(iocp: *mut IoCompletion, wf: *mut crate::ex::tp::WorkerFactory) {
    // SAFETY: per the contract.
    unsafe {
        (*iocp).queue.lock().worker_factory = wf.expose_provenance();
    }
}

/// Unbind `wf` from `iocp` during `WorkerFactory` teardown.
///
/// # Safety
/// `iocp` is a live `IO_COMPLETION_TYPE` object.
pub unsafe fn unbind_worker_factory(
    iocp: *mut IoCompletion,
    wf: *mut crate::ex::tp::WorkerFactory,
) {
    let addr = wf.addr();
    // SAFETY: per the contract.
    unsafe {
        let mut q = (*iocp).queue.lock();
        if q.worker_factory == addr {
            q.worker_factory = 0;
        }
    }
}

/// Post a completion packet onto `iocp` (safe at `<= DISPATCH_LEVEL`, e.g.
/// from `NtSetIoCompletion` or `WaitCompletionPacket` firing).
///
/// # Safety
/// `iocp` is a live `IO_COMPLETION_TYPE` object.
pub unsafe fn post(
    iocp: *mut IoCompletion,
    key: usize,
    apc_context: usize,
    status: NTSTATUS,
    information: usize,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { post_with_mini(iocp, key, apc_context, status, information, 0) }
}

/// Post a completion packet onto `iocp`, optionally carrying an
/// `IO_MINI_COMPLETION_PACKET_USER` pointer whose callback runs on dequeue.
///
/// # Safety
/// `iocp` is a live `IO_COMPLETION_TYPE` object; `mini_packet` is 0 or a live
/// `IO_MINI_COMPLETION_PACKET_USER` pointer.
unsafe fn post_with_mini(
    iocp: *mut IoCompletion,
    key: usize,
    apc_context: usize,
    status: NTSTATUS,
    information: usize,
    mini_packet: usize,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let wf_ref = unsafe {
        let mut q = (*iocp).queue.lock();
        if q.packets.try_reserve(1).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        q.packets.push_back(Packet {
            key,
            apc_context,
            status,
            information,
            mini_packet,
        });
        let wf = if q.worker_factory != 0 {
            crate::ob::object::ObRef::<crate::ex::tp::WorkerFactory>::try_new_typed(
                core::ptr::with_exposed_provenance_mut(q.worker_factory),
            )
        } else {
            None
        };
        drop(q);
        // Signal waiters outside `queue` lock (ObjectLock is taken outside ranked locks).
        wait::KeSetEvent(&raw mut (*iocp).ready, 0, 0);
        wf
    };
    if let Some(wf) = wf_ref {
        crate::ex::tp::on_iocp_packet(wf);
    }
    STATUS_SUCCESS
}

/// Current queue depth of `iocp`.
///
/// # Safety
/// `iocp` is a live `IO_COMPLETION_TYPE` object.
pub unsafe fn depth(iocp: *mut IoCompletion) -> u32 {
    // SAFETY: per the contract.
    unsafe { (*iocp).queue.lock().packets.len() as u32 }
}

/// Dispatcher header of `iocp`'s notification event (signaled while non-empty).
///
/// # Safety
/// `iocp` is a live `IO_COMPLETION_TYPE` object.
pub unsafe fn ready_event(iocp: *mut IoCompletion) -> *mut nk_ntabi::ke::DISPATCHER_HEADER {
    // SAFETY: per the contract; `ready` is a `KEVENT` whose header is at offset 0.
    unsafe { (&raw mut (*iocp).ready).cast() }
}

/// Non-blocking pop of up to `out.len()` completion packets from `iocp`.
///
/// # Safety
/// `iocp` is a live `IO_COMPLETION_TYPE` object.
pub unsafe fn try_pop(iocp: *mut IoCompletion, out: &mut [FileIoCompletionInformation]) -> usize {
    if out.is_empty() {
        return 0;
    }
    // SAFETY: per the contract.
    let mut q = unsafe { (*iocp).queue.lock() };
    let mut n = 0usize;
    let mut minis = alloc::vec::Vec::new();
    while n < out.len() {
        let Some(pkt) = q.packets.pop_front() else {
            break;
        };
        out[n] = FileIoCompletionInformation {
            key_context: core::ptr::with_exposed_provenance_mut(pkt.key),
            apc_context: core::ptr::with_exposed_provenance_mut(pkt.apc_context),
            status: pkt.status,
            _pad: 0,
            information: pkt.information,
        };
        if pkt.mini_packet != 0 {
            minis.push(pkt.mini_packet);
        }
        n += 1;
    }
    let became_empty = q.packets.is_empty();
    drop(q);
    if became_empty {
        // SAFETY: per the contract; clear `ready` only if still empty to avoid lost wakeups.
        unsafe {
            wait::KeClearEvent(&raw mut (*iocp).ready);
            if !(*iocp).queue.lock().packets.is_empty() {
                wait::KeSetEvent(&raw mut (*iocp).ready, 0, 0);
            }
        }
    }
    for mp in minis {
        // SAFETY: `mp` came from `post_with_mini` and is finished outside the queue lock.
        unsafe { finish_mini_packet(mp) };
    }
    n
}

/// Dequeue up to `out.len()` completion packets from `iocp`, blocking until
/// at least one packet arrives, `timeout` expires, or an alert/user APC wakes
/// an alertable wait.
///
/// # Safety
/// `iocp` is a live `IO_COMPLETION_TYPE` object at `PASSIVE_LEVEL`.
pub unsafe fn remove_ex(
    iocp: *mut IoCompletion,
    out: &mut [FileIoCompletionInformation],
    timeout: Option<i64>,
    alertable: bool,
    mode: i8,
) -> Result<usize, NTSTATUS> {
    if out.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let deadline = timeout.map(|due| {
        if due == 0 {
            0i64
        } else {
            nk_ke::wait::deadline(due, crate::ke::time::system_time())
        }
    });
    loop {
        // Fast path: try popping under queue lock.
        let popped = {
            // SAFETY: per the contract.
            let mut q = unsafe { (*iocp).queue.lock() };
            let mut n = 0usize;
            let mut minis = alloc::vec::Vec::new();
            while n < out.len() {
                let Some(pkt) = q.packets.pop_front() else {
                    break;
                };
                out[n] = FileIoCompletionInformation {
                    key_context: core::ptr::with_exposed_provenance_mut(pkt.key),
                    apc_context: core::ptr::with_exposed_provenance_mut(pkt.apc_context),
                    status: pkt.status,
                    _pad: 0,
                    information: pkt.information,
                };
                if pkt.mini_packet != 0 {
                    minis.push(pkt.mini_packet);
                }
                n += 1;
            }
            let became_empty = q.packets.is_empty();
            drop(q);
            if became_empty {
                // SAFETY: per the contract; clear `ready` only if still empty to avoid lost wakeups.
                unsafe {
                    wait::KeClearEvent(&raw mut (*iocp).ready);
                    if !(*iocp).queue.lock().packets.is_empty() {
                        wait::KeSetEvent(&raw mut (*iocp).ready, 0, 0);
                    }
                }
            }
            for mp in minis {
                // SAFETY: `mp` came from `post_with_mini` and is finished outside the queue lock.
                unsafe { finish_mini_packet(mp) };
            }
            n
        };
        if popped > 0 {
            return Ok(popped);
        }
        if deadline == Some(0) {
            return Err(STATUS_TIMEOUT);
        }
        // Compute remaining timeout as absolute time (or None).
        let wait_due = deadline;
        // SAFETY: `iocp` is live and `ready` is a `KEVENT`.
        let st = unsafe {
            wait::wait_as(
                Some((&raw mut (*iocp).ready).cast()),
                wait_due,
                mode,
                alertable,
            ) as NTSTATUS
        };
        if st != STATUS_SUCCESS {
            return Err(st);
        }
    }
}

/// [`NtCreateIoCompletion`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntcreateiocompletion).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreateIoCompletion(
    io_completion_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    number_of_concurrent_threads: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let oa = match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(oa) => oa,
        Err(st) => return st,
    };
    let (root, name, attrs, sd_ptr) = match oa {
        Some(a) => (
            a.root,
            a.name.unwrap_or_default(),
            a.attributes,
            a.security_descriptor,
        ),
        None => (
            core::ptr::null_mut(),
            alloc::vec::Vec::new(),
            0,
            core::ptr::null_mut(),
        ),
    };
    // SAFETY: `sd_ptr` satisfies `mode`; `IO_COMPLETION_TYPE.generic_mapping()` is static.
    let sd = match unsafe {
        crate::se::assign_created_sd(
            sd_ptr,
            false,
            object::IO_COMPLETION_TYPE.generic_mapping(),
            mode,
        )
    } {
        Ok(sd) => sd,
        Err(st) => return st,
    };
    let body = if name.is_empty() {
        object::create(&object::IO_COMPLETION_TYPE, size_of::<IoCompletion>())
    } else {
        object::create_named(
            &object::IO_COMPLETION_TYPE,
            size_of::<IoCompletion>(),
            ob::leaf(&name),
        )
    };
    let Some(body) = body else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `body` is a fresh `IoCompletion` allocation.
    unsafe { init_body(body.cast(), number_of_concurrent_threads) };
    // SAFETY: `body` starts with 1 reference.
    let held = unsafe { object::ObRef::adopt(body) };
    if let Some(ref sd_bytes) = sd
        // SAFETY: `held` keeps `body` alive.
        && !unsafe { ob::security::set(held.body(), sd_bytes) }
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    let (target_ref, existed) = if !name.is_empty() {
        let start = match ob::resolve_namespace_root(root, false, mode) {
            Ok(d) => d,
            Err(st) => return st,
        };
        let permanent = (attrs & OBJ_PERMANENT) != 0;
        let open_if = (attrs & OBJ_OPENIF) != 0;
        // SAFETY: `held` is a live `IO_COMPLETION_TYPE` object created with `create_named`.
        match unsafe {
            ob::insert_named_as(
                start.as_ref().map(object::ObRef::body),
                &name,
                held.body(),
                &object::IO_COMPLETION_TYPE,
                permanent,
                open_if,
                mode,
            )
        } {
            Ok((found, true)) => {
                // SAFETY: `insert_named` returned a new reference to the existing object.
                (unsafe { object::ObRef::adopt(found) }, true)
            }
            Ok((_, false)) => (held, false),
            Err(st) => return st,
        }
    } else {
        (held, false)
    };

    let kernel_handle = handle::is_kernel_handle_open(mode, attrs);
    // SAFETY: `target_ref` keeps the object alive while opening the handle.
    let h = match unsafe {
        handle::open_with(
            target_ref.body(),
            desired_access,
            Attributes {
                inherit: (attrs & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(io_completion_handle, h as *mut c_void, mode) } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    if existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    }
}

/// `NtOpenIoCompletion`: open an existing named I/O completion port.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenIoCompletion(
    io_completion_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let Some(oa) = (match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(oa) => oa,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let name = oa.name.unwrap_or_default();
    if name.is_empty() {
        return STATUS_OBJECT_NAME_INVALID;
    }
    // SAFETY: `parse_context` is null.
    let (found, granted) = match unsafe {
        ob::open_by_name(
            oa.root,
            &name,
            oa.attributes,
            Some(&object::IO_COMPLETION_TYPE),
            desired_access,
            mode,
            core::ptr::null_mut(),
        )
    } {
        Ok(res) => res,
        Err(st) => return st,
    };
    let kernel_handle = handle::is_kernel_handle_open(mode, oa.attributes);
    // SAFETY: `found` keeps the object alive while opening the handle.
    let h = match unsafe {
        handle::open_with(
            found.body(),
            granted,
            Attributes {
                inherit: (oa.attributes & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(io_completion_handle, h as *mut c_void, mode) } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// `NtSetIoCompletion`: post a completion packet to `io_completion_handle`.
pub extern "C" fn NtSetIoCompletion(
    io_completion_handle: *mut c_void,
    key_context: *mut c_void,
    apc_context: *mut c_void,
    io_status: NTSTATUS,
    io_status_information: usize,
) -> NTSTATUS {
    let mode = capture::handle_mode(capture::mode());
    let (held, _) = match handle::reference_typed::<IoCompletion>(
        nk_ntabi::ob::Handle::from_raw(io_completion_handle),
        IO_COMPLETION_MODIFY_STATE,
        mode,
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `held` is a live `IoCompletion`.
    unsafe {
        post(
            held.as_ptr(),
            key_context.addr(),
            apc_context.addr(),
            io_status,
            io_status_information,
        )
    }
}

/// `NtSetIoCompletionEx`: post a completion packet (accepting an optional
/// reserve packet handle).
pub extern "C" fn NtSetIoCompletionEx(
    io_completion_handle: *mut c_void,
    _io_completion_packet_handle: *mut c_void,
    key_context: *mut c_void,
    apc_context: *mut c_void,
    io_status: NTSTATUS,
    io_status_information: usize,
) -> NTSTATUS {
    NtSetIoCompletion(
        io_completion_handle,
        key_context,
        apc_context,
        io_status,
        io_status_information,
    )
}

/// `NtQueryIoCompletion`: query queue depth (`IoCompletionBasicInformation` = class 0, 4 bytes).
///
/// # Safety
/// Output buffer and `return_length` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryIoCompletion(
    io_completion_handle: *mut c_void,
    class: u32,
    information: *mut u8,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    if class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if !return_length.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(return_length, 4u32, mode) } {
            return st;
        }
    }
    if length < 4 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let (held, _) = match handle::reference_typed::<IoCompletion>(
        nk_ntabi::ob::Handle::from_raw(io_completion_handle),
        IO_COMPLETION_QUERY_STATE,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `held` is a live `IoCompletion`.
    let d = unsafe { depth(held.as_ptr()) };
    // SAFETY: per the contract.
    match unsafe { capture::write(information.cast::<u32>(), d, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtRemoveIoCompletion`: dequeue one packet from `io_completion_handle`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtRemoveIoCompletion(
    io_completion_handle: *mut c_void,
    key_context: *mut *mut c_void,
    apc_context: *mut *mut c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let (held, _) = match handle::reference_typed::<IoCompletion>(
        nk_ntabi::ob::Handle::from_raw(io_completion_handle),
        IO_COMPLETION_MODIFY_STATE,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let mut entry = [FileIoCompletionInformation::ZERO];
    // SAFETY: `held` is a live `IoCompletion`.
    match unsafe { remove_ex(held.as_ptr(), &mut entry, timeout_val, false, mode) } {
        Ok(_) => {
            // SAFETY: per the contract.
            unsafe {
                if let Err(st) = capture::write(key_context, entry[0].key_context, mode) {
                    return st;
                }
                if let Err(st) = capture::write(apc_context, entry[0].apc_context, mode) {
                    return st;
                }
                if let Err(st) = capture::write_iosb(
                    io_status_block,
                    IO_STATUS_BLOCK {
                        Status: entry[0].status,
                        Information: entry[0].information,
                    },
                    mode,
                ) {
                    return st;
                }
            }
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

/// `NtRemoveIoCompletionEx`: batch-dequeue up to `count` packets from `io_completion_handle`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtRemoveIoCompletionEx(
    io_completion_handle: *mut c_void,
    io_completion_information: *mut FileIoCompletionInformation,
    count: u32,
    num_entries_removed: *mut u32,
    timeout: *const i64,
    alertable: u8,
) -> NTSTATUS {
    let mode = capture::mode();
    if count == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let capped = (count as usize).min(64);
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let (held, _) = match handle::reference_typed::<IoCompletion>(
        nk_ntabi::ob::Handle::from_raw(io_completion_handle),
        IO_COMPLETION_MODIFY_STATE,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let mut entries = [FileIoCompletionInformation::ZERO; 64];
    // SAFETY: `held` is a live `IoCompletion`.
    match unsafe {
        remove_ex(
            held.as_ptr(),
            &mut entries[..capped],
            timeout_val,
            alertable != 0,
            mode,
        )
    } {
        Ok(n) => {
            let bytes_len = n * size_of::<FileIoCompletionInformation>();
            // SAFETY: `FileIoCompletionInformation` has explicit `_pad: 0` with no
            // uninitialized padding bytes anywhere in its 32-byte layout.
            let src =
                unsafe { core::slice::from_raw_parts(entries.as_ptr().cast::<u8>(), bytes_len) };
            // SAFETY: per the contract; `copy_to_caller` and `write` probe user pointers.
            unsafe {
                if let Err(st) =
                    capture::copy_to_caller(io_completion_information.cast::<u8>(), src, mode)
                {
                    return st;
                }
                if let Err(st) = capture::write(num_entries_removed, n as u32, mode) {
                    return st;
                }
            }
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

/// [`IoSetIoCompletion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/):
/// post a completion packet onto an `IO_COMPLETION_TYPE` object from kernel mode.
///
/// # Safety
/// `io_completion` must be a live `IO_COMPLETION_TYPE` object pointer.
pub unsafe extern "C" fn IoSetIoCompletion(
    io_completion: *mut IoCompletion,
    key_context: *mut c_void,
    apc_context: *mut c_void,
    io_status: NTSTATUS,
    io_status_information: usize,
    _quota: u8,
) -> NTSTATUS {
    if io_completion.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe {
        post(
            io_completion,
            key_context.expose_provenance(),
            apc_context.expose_provenance(),
            io_status,
            io_status_information,
        )
    }
}

/// `IoSetIoCompletionEx`: post a completion packet onto an `IO_COMPLETION_TYPE`
/// object, optionally using a caller-supplied mini completion packet.
///
/// # Safety
/// `io_completion` must be a live `IO_COMPLETION_TYPE` object pointer;
/// `mini_packet` is null or a live `IO_MINI_COMPLETION_PACKET_USER`.
pub unsafe extern "C" fn IoSetIoCompletionEx(
    io_completion: *mut IoCompletion,
    key_context: *mut c_void,
    apc_context: *mut c_void,
    io_status: NTSTATUS,
    io_status_information: usize,
    _quota: u8,
    mini_packet: *mut nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER,
) -> NTSTATUS {
    if io_completion.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mp_addr = if mini_packet.is_null() {
        0
    } else {
        // SAFETY: per the contract.
        unsafe {
            (*mini_packet).KeyContext = key_context;
            (*mini_packet).ApcContext = apc_context;
            (*mini_packet).IoStatus = io_status;
            (*mini_packet).IoStatusInformation = io_status_information;
        }
        mini_packet.expose_provenance()
    };
    // SAFETY: per the contract.
    unsafe {
        post_with_mini(
            io_completion,
            key_context.expose_provenance(),
            apc_context.expose_provenance(),
            io_status,
            io_status_information,
            mp_addr,
        )
    }
}

/// `IoAllocateMiniCompletionPacket`: allocate and initialize an
/// `IO_MINI_COMPLETION_PACKET_USER` (80 bytes, `PacketType = 4`, `Allocated = 1`).
pub extern "C" fn IoAllocateMiniCompletionPacket(
    callback: Option<nk_ntabi::io::PIO_MINI_COMPLETION_PACKET_CALLBACK>,
    context: *mut c_void,
) -> *mut nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER {
    let mp = crate::mm::pool::alloc_zeroed(
        size_of::<nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER>(),
        TAG_MINI_PACKET,
    )
    .cast::<nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER>();
    if mp.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `mp` is fresh zeroed pool storage of exact `IO_MINI_COMPLETION_PACKET_USER` size.
    unsafe {
        (*mp).PacketType = IO_MINI_COMPLETION_PACKET_TYPE;
        (*mp).MiniPacketCallback = callback;
        (*mp).Context = context;
        (*mp).Allocated = 1;
    }
    mp
}

/// `IoInitializeMiniCompletionPacket`: initialize a caller-embedded
/// `IO_MINI_COMPLETION_PACKET_USER` (`PacketType = 4`, `Allocated = 0`).
///
/// # Safety
/// `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER` storage.
pub unsafe extern "C" fn IoInitializeMiniCompletionPacket(
    mini_packet: *mut nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER,
    callback: Option<nk_ntabi::io::PIO_MINI_COMPLETION_PACKET_CALLBACK>,
    context: *mut c_void,
) {
    if mini_packet.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        (*mini_packet).PacketType = IO_MINI_COMPLETION_PACKET_TYPE;
        (*mini_packet).MiniPacketCallback = callback;
        (*mini_packet).Context = context;
        (*mini_packet).Allocated = 0;
    }
}

/// `IoFreeMiniCompletionPacket`: clear callback and release a pool-allocated
/// mini completion packet returned by [`IoAllocateMiniCompletionPacket`].
///
/// # Safety
/// `mini_packet` is null or a live `IO_MINI_COMPLETION_PACKET_USER`.
pub unsafe extern "C" fn IoFreeMiniCompletionPacket(
    mini_packet: *mut nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER,
) {
    if mini_packet.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        (*mini_packet).MiniPacketCallback = None;
        if (*mini_packet).Allocated != 0 {
            let _ = crate::mm::pool::free(mini_packet.cast());
        }
    }
}
