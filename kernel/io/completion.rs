//! I/O Completion Ports (`IO_COMPLETION_TYPE`): FIFO packet queues supporting
//! `NtCreateIoCompletion`, `NtOpenIoCompletion`, `NtSetIoCompletion(Ex)`,
//! `NtQueryIoCompletion`, and `NtRemoveIoCompletion(Ex)`.

#![allow(non_snake_case)]

use crate::ke::spinlock::{Rank, SpinLock};
use crate::ke::wait;
use crate::ob::{self, handle, object};
use crate::svc::capture::{self, CallerIn, CallerOut, CallerOutBuf};
use alloc::collections::VecDeque;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::io::IO_STATUS_BLOCK;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::{Handle, OBJ_INHERIT, OBJ_OPENIF, OBJ_PERMANENT, OBJECT_ATTRIBUTES};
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

crate::impl_pod_struct!(FileIoCompletionInformation {
    key_context: *mut c_void,
    apc_context: *mut c_void,
    status: NTSTATUS,
    _pad: u32,
    information: usize,
});

impl FileIoCompletionInformation {
    pub const ZERO: Self = Self {
        key_context: core::ptr::null_mut(),
        apc_context: core::ptr::null_mut(),
        status: 0,
        _pad: 0,
        information: 0,
    };

    /// View a slice of entries as initialized bytes.
    ///
    /// Safe because every byte of `FileIoCompletionInformation` (including
    /// `_pad`) is an initialized field with no implicit padding.
    #[inline]
    pub fn as_bytes_slice(entries: &[Self]) -> &[u8] {
        let len = core::mem::size_of_val(entries);
        // SAFETY: `FileIoCompletionInformation` has explicit `_pad` covering all
        // 32 bytes (checked by the const assertions above), so there are no
        // uninitialized padding bytes.
        unsafe { core::slice::from_raw_parts(entries.as_ptr().cast::<u8>(), len) }
    }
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
    ready: object::Opaque<KEVENT>,
    queue: SpinLock<QueueState>,
    concurrency: u32,
}

// SAFETY: `IO_COMPLETION_TYPE` bodies are `IoCompletion` initialized before publication.
unsafe impl object::TypedBody for IoCompletion {
    const TYPE: &'static object::ObjectType = &object::IO_COMPLETION_TYPE;
}

// SAFETY: `IoCompletion` is NK-private; `ready` is wrapped in `Opaque<KEVENT>`
// (mutated exclusively via dispatcher raw pointers), `queue` is synchronized by
// `SpinLock`, and `concurrency` is immutable after initialization.
unsafe impl object::SafeBody for IoCompletion {}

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

impl IoCompletion {
    /// Allocate and initialize a new `IoCompletion` body (named or unnamed).
    fn create(name: &[u16], concurrency: u32) -> Option<object::ObRef<Self>> {
        let init = Self {
            // SAFETY: `KEVENT` is POD and initialized immediately below.
            ready: object::Opaque::new(unsafe { core::mem::zeroed() }),
            queue: SpinLock::new(
                Rank::IoCompletion,
                QueueState {
                    packets: VecDeque::new(),
                    worker_factory: 0,
                },
            ),
            concurrency,
        };
        let held = if name.is_empty() {
            object::create_typed(init)?
        } else {
            object::create_named_typed(ob::leaf(name), init)?
        };
        // SAFETY: `held.ready` is freshly allocated and unshared.
        unsafe {
            wait::KeInitializeEvent(held.ready.as_ptr(), 0 /* NotificationEvent */, 0)
        };
        Some(held)
    }

    /// Bind `wf` (`WORKER_FACTORY_TYPE`) to receive packet arrival
    /// notifications whenever a completion packet is posted to `self`.
    ///
    /// # Safety
    /// `wf` is a live `WORKER_FACTORY_TYPE` object that calls
    /// [`Self::unbind_worker_factory`] in its delete procedure before dropping
    /// its reference to `self`.
    pub unsafe fn bind_worker_factory(&self, wf: *mut crate::ex::tp::WorkerFactory) {
        self.queue.lock().worker_factory = wf.expose_provenance();
    }

    /// Unbind `wf` from `self` during `WorkerFactory` teardown.
    pub fn unbind_worker_factory(&self, wf: *mut crate::ex::tp::WorkerFactory) {
        let addr = wf.addr();
        let mut q = self.queue.lock();
        if q.worker_factory == addr {
            q.worker_factory = 0;
        }
    }

    /// Post a completion packet onto `self` (safe at `<= DISPATCH_LEVEL`, e.g.
    /// from `NtSetIoCompletion` or `WaitCompletionPacket` firing).
    pub fn post(
        &self,
        key: usize,
        apc_context: usize,
        status: NTSTATUS,
        information: usize,
    ) -> NTSTATUS {
        // SAFETY: `mini_packet == 0` requires no external packet pointer.
        unsafe { self.post_with_mini(key, apc_context, status, information, 0) }
    }

    /// Post a completion packet onto `self`, optionally carrying an
    /// `IO_MINI_COMPLETION_PACKET_USER` pointer whose callback runs on dequeue.
    ///
    /// # Safety
    /// `mini_packet` is 0 or a live `IO_MINI_COMPLETION_PACKET_USER` pointer.
    unsafe fn post_with_mini(
        &self,
        key: usize,
        apc_context: usize,
        status: NTSTATUS,
        information: usize,
        mini_packet: usize,
    ) -> NTSTATUS {
        let mut q = self.queue.lock();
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
        let wf_ref = if q.worker_factory != 0 {
            // SAFETY: `worker_factory` is cleared in `wf_deleted` before the
            // `WorkerFactory` drops its reference to `self`.
            unsafe {
                object::ObRef::<crate::ex::tp::WorkerFactory>::try_new_typed(
                    core::ptr::with_exposed_provenance_mut(q.worker_factory),
                )
            }
        } else {
            None
        };
        drop(q);
        // Signal waiters outside `queue` lock (ObjectLock is taken outside ranked locks).
        // SAFETY: `self.ready` is an initialized `KEVENT` inside `self`.
        unsafe { wait::KeSetEvent(self.ready.as_ptr(), 0, 0) };
        if let Some(wf) = wf_ref {
            crate::ex::tp::on_iocp_packet(wf);
        }
        STATUS_SUCCESS
    }

    /// Current queue depth of `self`.
    pub fn depth(&self) -> u32 {
        self.queue.lock().packets.len() as u32
    }

    /// Dispatcher header of `self`'s notification event (signaled while non-empty).
    pub fn ready_event(&self) -> *mut nk_ntabi::ke::DISPATCHER_HEADER {
        self.ready.as_ptr().cast()
    }

    /// Non-blocking pop of up to `out.len()` completion packets from `self`.
    pub fn try_pop(&self, out: &mut [FileIoCompletionInformation]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let mut q = self.queue.lock();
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
            // Clear `ready` only if still empty to avoid lost wakeups.
            // SAFETY: `self.ready` is a live `KEVENT`.
            unsafe { wait::KeClearEvent(self.ready.as_ptr()) };
            if !self.queue.lock().packets.is_empty() {
                // SAFETY: `self.ready` is a live `KEVENT`.
                unsafe { wait::KeSetEvent(self.ready.as_ptr(), 0, 0) };
            }
        }
        for mp in minis {
            // SAFETY: `mp` came from `post_with_mini` and is finished outside the queue lock.
            unsafe { finish_mini_packet(mp) };
        }
        n
    }

    /// Dequeue up to `out.len()` completion packets from `self`, blocking until
    /// at least one packet arrives, `timeout` expires, or an alert/user APC
    /// wakes an alertable wait.
    pub fn remove_ex(
        &self,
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
            let popped = self.try_pop(out);
            if popped > 0 {
                return Ok(popped);
            }
            if deadline == Some(0) {
                return Err(STATUS_TIMEOUT);
            }
            // SAFETY: `self.ready` is a live `KEVENT`.
            let st = unsafe {
                wait::wait_as(Some(self.ready_event()), deadline, mode, alertable) as NTSTATUS
            };
            if st != STATUS_SUCCESS {
                return Err(st);
            }
        }
    }
}

/// [`NtCreateIoCompletion`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntcreateiocompletion).
pub(crate) fn create_io_completion(
    io_completion_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    number_of_concurrent_threads: u32,
) -> NTSTATUS {
    let mode = io_completion_handle.mode();
    let oa = match object_attributes.capture_oa() {
        Ok(oa) => oa,
        Err(st) => return st,
    };
    let (root, name, attrs, sd_buf) = match oa {
        Some(a) => {
            let sd = a.security_descriptor_buf(mode);
            (a.root, a.name.unwrap_or_default(), a.attributes, sd)
        }
        None => (
            core::ptr::null_mut(),
            alloc::vec::Vec::new(),
            0,
            capture::CallerSelfDelimited::null(mode),
        ),
    };
    let sd = match crate::se::assign_created_sd_from_caller(
        sd_buf,
        false,
        &object::IO_COMPLETION_TYPE.generic_mapping_copy(),
    ) {
        Ok(sd) => sd,
        Err(st) => return st,
    };
    let Some(held) = IoCompletion::create(&name, number_of_concurrent_threads) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    if let Some(ref sd_bytes) = sd
        && !ob::security::set_typed(&held, sd_bytes)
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
        match ob::insert_named_typed(start.as_ref(), &name, held, permanent, open_if, mode) {
            Ok(res) => res,
            Err(st) => return st,
        }
    } else {
        (held, false)
    };

    let kernel_handle = handle::is_kernel_handle_open(mode, attrs);
    let h = match handle::open_typed(
        &target_ref,
        desired_access,
        Attributes {
            inherit: (attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    ) {
        Ok(h) => h,
        Err(st) => return st,
    };
    if let Err(st) = io_completion_handle.write(h) {
        let _ = handle::close_for(h.as_u64(), capture::handle_mode(mode));
        return st;
    }
    if existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    }
}

/// `NtOpenIoCompletion`: open an existing named I/O completion port.
pub(crate) fn open_io_completion(
    io_completion_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
) -> NTSTATUS {
    let mode = io_completion_handle.mode();
    let Some(oa) = (match object_attributes.capture_oa() {
        Ok(oa) => oa,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let name = oa.name.unwrap_or_default();
    if name.is_empty() {
        return STATUS_OBJECT_NAME_INVALID;
    }
    let (found, granted) = match ob::open_by_name_typed::<IoCompletion>(
        oa.root,
        &name,
        oa.attributes,
        desired_access,
        mode,
    ) {
        Ok(res) => res,
        Err(st) => return st,
    };
    let kernel_handle = handle::is_kernel_handle_open(mode, oa.attributes);
    let h = match handle::open_typed(
        &found,
        granted,
        Attributes {
            inherit: (oa.attributes & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    ) {
        Ok(h) => h,
        Err(st) => return st,
    };
    if let Err(st) = io_completion_handle.write(h) {
        let _ = handle::close_for(h.as_u64(), capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// `NtSetIoCompletion`: post a completion packet to `io_completion_handle`.
pub extern "C" fn NtSetIoCompletion(
    io_completion_handle: Handle,
    key_context: *mut c_void,
    apc_context: *mut c_void,
    io_status: NTSTATUS,
    io_status_information: usize,
) -> NTSTATUS {
    let mode = capture::handle_mode(capture::mode());
    let (held, _) = match handle::reference_typed::<IoCompletion>(
        io_completion_handle,
        IO_COMPLETION_MODIFY_STATE,
        mode,
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    held.post(
        key_context.addr(),
        apc_context.addr(),
        io_status,
        io_status_information,
    )
}

/// `NtSetIoCompletionEx`: post a completion packet (accepting an optional
/// reserve packet handle).
pub extern "C" fn NtSetIoCompletionEx(
    io_completion_handle: Handle,
    _io_completion_packet_handle: Handle,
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
pub(crate) fn query_io_completion(
    io_completion_handle: Handle,
    class: u32,
    information: CallerOutBuf,
    length: u32,
    return_length: CallerOut<u32>,
) -> NTSTATUS {
    let mode = information.mode();
    if class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if let Err(st) = return_length.write_opt(4u32) {
        return st;
    }
    if length < 4 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let (held, _) = match handle::reference_typed::<IoCompletion>(
        io_completion_handle,
        IO_COMPLETION_QUERY_STATE,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let d = held.depth();
    match information.write(d) {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtRemoveIoCompletion`: dequeue one packet from `io_completion_handle`.
pub(crate) fn remove_io_completion(
    io_completion_handle: Handle,
    key_context: CallerOut<*mut c_void>,
    apc_context: CallerOut<*mut c_void>,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    timeout: CallerIn<i64>,
) -> NTSTATUS {
    let mode = key_context.mode();
    let timeout_val = match timeout.read_opt() {
        Ok(v) => v,
        Err(st) => return st,
    };
    let (held, _) = match handle::reference_typed::<IoCompletion>(
        io_completion_handle,
        IO_COMPLETION_MODIFY_STATE,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let mut entry = [FileIoCompletionInformation::ZERO];
    match held.remove_ex(&mut entry, timeout_val, false, mode) {
        Ok(_) => {
            if let Err(st) = key_context.write(entry[0].key_context) {
                return st;
            }
            if let Err(st) = apc_context.write(entry[0].apc_context) {
                return st;
            }
            if let Err(st) = io_status_block.write_iosb(IO_STATUS_BLOCK {
                Status: entry[0].status,
                Information: entry[0].information,
            }) {
                return st;
            }
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

/// `NtRemoveIoCompletionEx`: batch-dequeue up to `count` packets from `io_completion_handle`.
pub(crate) fn remove_io_completion_ex(
    io_completion_handle: Handle,
    io_completion_information: CallerOutBuf,
    count: u32,
    num_entries_removed: CallerOut<u32>,
    timeout: CallerIn<i64>,
    alertable: u8,
) -> NTSTATUS {
    let mode = io_completion_information.mode();
    if count == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let capped = (count as usize).min(64);
    let timeout_val = match timeout.read_opt() {
        Ok(v) => v,
        Err(st) => return st,
    };
    let (held, _) = match handle::reference_typed::<IoCompletion>(
        io_completion_handle,
        IO_COMPLETION_MODIFY_STATE,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let mut entries = [FileIoCompletionInformation::ZERO; 64];
    match held.remove_ex(&mut entries[..capped], timeout_val, alertable != 0, mode) {
        Ok(n) => {
            let src = FileIoCompletionInformation::as_bytes_slice(&entries[..n]);
            if let Err(st) = io_completion_information.copy_from_slice(src) {
                return st;
            }
            if let Err(st) = num_entries_removed.write(n as u32) {
                return st;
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
    // SAFETY: per the contract; `IoCompletion: SafeBody`.
    let iocp = unsafe { &*io_completion };
    iocp.post(
        key_context.expose_provenance(),
        apc_context.expose_provenance(),
        io_status,
        io_status_information,
    )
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
    // SAFETY: per the contract; `IoCompletion: SafeBody` and `mp_addr` is live or 0.
    unsafe {
        (*io_completion).post_with_mini(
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
