//! I/O Completion Ports (`IO_COMPLETION_TYPE`): FIFO packet queues supporting
//! `NtCreateIoCompletion`, `NtOpenIoCompletion`, `NtSetIoCompletion(Ex)`,
//! `NtQueryIoCompletion`, and `NtRemoveIoCompletion(Ex)`.

#![allow(non_snake_case)]

use crate::kcore::seh::{self, DriverCall, DriverFn, Guard};
use crate::kcore::spinlock::{Rank, SpinLock};
use crate::kcore::wait;
use crate::object::{handle, object};
use crate::syscall::capture::{Requestor, UserIn, UserOut, UserOutBuf, UserVa};
use alloc::collections::VecDeque;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::io::IO_STATUS_BLOCK;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::{Handle, OBJ_INHERIT, OBJ_OPENIF, OBJ_PERMANENT, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_object::handles::Attributes;

pub(crate) const IO_COMPLETION_QUERY_STATE: u32 = 0x0001;
pub(crate) const IO_COMPLETION_MODIFY_STATE: u32 = 0x0002;

/// `FILE_IO_COMPLETION_INFORMATION` (32 bytes): one entry returned by
/// `NtRemoveIoCompletionEx` and `NtWaitForWorkViaWorkerFactory`.
///
/// The 4-byte padding after `status` (matching `IO_STATUS_BLOCK`) is an
/// explicit zeroed field so every byte of the struct is initialized and no
/// uninitialized padding bytes can ever be read or copied to user mode.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct FileIoCompletionInformation {
    pub key_context: UserVa,
    pub apc_context: UserVa,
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
    key_context: UserVa,
    apc_context: UserVa,
    status: NTSTATUS,
    _pad: u32,
    information: usize,
});

impl FileIoCompletionInformation {
    pub(crate) const ZERO: Self = Self {
        key_context: UserVa::NULL,
        apc_context: UserVa::NULL,
        status: 0,
        _pad: 0,
        information: 0,
    };

    /// View a slice of entries as initialized bytes.
    ///
    /// Safe because every byte of `FileIoCompletionInformation` (including
    /// `_pad`) is an initialized field with no implicit padding.
    #[inline]
    pub(crate) fn as_bytes_slice(entries: &[Self]) -> &[u8] {
        nk_pod::as_bytes_slice(entries)
    }
}

const TAG_MINI_PACKET: u32 = u32::from_le_bytes(*b"IoMp");
const IO_MINI_COMPLETION_PACKET_TYPE: u32 = 4;

/// One queued completion packet.
#[derive(Clone, Copy)]
pub(crate) struct Packet {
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
    // SAFETY: `mp` is a live `IO_MINI_COMPLETION_PACKET_USER` passed to `IoSetIoCompletionEx`.
    let cb = unsafe { (*mp).MiniPacketCallback };
    // SAFETY: `mp` is a live `IO_MINI_COMPLETION_PACKET_USER`.
    let ctx = unsafe { (*mp).Context };
    // SAFETY: `mp` is a live `IO_MINI_COMPLETION_PACKET_USER`.
    let alloc = unsafe { (*mp).Allocated };
    if cb.is_some() {
        // SAFETY: `cb` is a valid driver mini-completion callback for `mp` and `ctx`, invoked with no spinlock held.
        let _ = unsafe { cb.call((mp, ctx), &Guard::Nothing) };
    } else if alloc != 0 {
        // SAFETY: `mp` was pool-allocated by `IoAllocateMiniCompletionPacket` and has no callback to free it.
        drop(unsafe { crate::memory::pool::PoolBlock::adopt(mp.cast()) });
    }
}

/// Inner queue and optional bound `WORKER_FACTORY_TYPE` weak reference
/// protected by `IoCompletion.queue` (`Rank::IoCompletion`).
struct QueueState {
    packets: VecDeque<Packet>,
    /// Lock-witnessed weak reference to a bound `WorkerFactory` (`None` if
    /// unbound). Cleared in `wf_deleted` before `WorkerFactory` drops its
    /// `iocp: ObRef`.
    worker_factory: Option<object::Weak<crate::executive::tp::WorkerFactory, QueueState>>,
}

// SAFETY: `WorkerFactory`'s delete procedure (`wf_deleted`) calls
// `wf.iocp.unbind_worker_factory(wf)` (acquiring `self.queue`) before
// dropping `WorkerFactory` and its pool block.
unsafe impl object::WeakGuarded<QueueState> for crate::executive::tp::WorkerFactory {}

/// Body of an `IO_COMPLETION_TYPE` object.
#[repr(C)]
pub(crate) struct IoCompletion {
    /// Signaled whenever `queue` is non-empty (`NotificationEvent`). First
    /// in the body: it is what a wait on a handle to the port waits on
    /// (`object::event::waitable_dispatcher`).
    ready: object::Opaque<KEVENT>,
    queue: SpinLock<QueueState>,
    concurrency: u32,
}

const _: () = assert!(core::mem::offset_of!(IoCompletion, ready) == 0);

// SAFETY: `IO_COMPLETION_TYPE` bodies are `IoCompletion` initialized before publication.
unsafe impl object::TypedBody for IoCompletion {
    const TYPE: &'static object::ObjectType = &object::IO_COMPLETION_TYPE;
}

// SAFETY: `IoCompletion` is NK-private; `ready` is wrapped in `Opaque<KEVENT>`
// (mutated exclusively via dispatcher raw pointers), `queue` is synchronized by
// `SpinLock`, and `concurrency` is immutable after initialization.
unsafe impl object::SafeBody for IoCompletion {}

crate::define_right!(IoCompletion =>
    pub(crate) struct IoCompletionQueryState = IO_COMPLETION_QUERY_STATE;
    pub(crate) struct IoCompletionModifyState = IO_COMPLETION_MODIFY_STATE;
);

/// `IO_COMPLETION_TYPE`'s delete procedure.
///
/// # Safety
/// `body` is a live `IoCompletion` object with zero remaining references.
pub(crate) unsafe extern "C" fn deleted(body: *mut c_void) {
    let iocp = body.cast::<IoCompletion>();
    // SAFETY: `iocp` is a live `IoCompletion` with exclusive access during deletion.
    let drained: alloc::vec::Vec<Packet> =
        unsafe { (*iocp).queue.lock() }.packets.drain(..).collect();
    seh::for_each_drop_on_unwind(drained.into_iter(), |pkt| {
        // SAFETY: `pkt.mini_packet` is 0 or a live `IO_MINI_COMPLETION_PACKET_USER`.
        unsafe { finish_mini_packet(pkt.mini_packet) };
    });
    // SAFETY: `iocp` has zero remaining references and is ready to be dropped in place.
    unsafe { core::ptr::drop_in_place(iocp) };
}

impl IoCompletion {
    /// Allocate and initialize a new `IoCompletion` body (named or unnamed).
    fn create(name: &[u16], concurrency: u32) -> Option<object::ObRef<Self>> {
        let init = object::InitPinned::infallible(
            Self {
                ready: object::Opaque::zeroed(),
                queue: SpinLock::new(
                    Rank::IoCompletion,
                    QueueState {
                        packets: VecDeque::new(),
                        worker_factory: None,
                    },
                ),
                concurrency,
            },
            |placed| {
                placed.init_event(|c| &c.ready, 0 /* NotificationEvent */, 0);
                Ok(())
            },
        );
        if name.is_empty() {
            object::create_in_place(init)
        } else {
            object::create_named_in_place(crate::object::leaf(name), init)
        }
    }

    /// Bind `wf` (`WORKER_FACTORY_TYPE`) to receive packet arrival
    /// notifications whenever a completion packet is posted to `self`.
    ///
    /// Asserts that `self` is the exact `IoCompletion` owned by `wf.iocp` so
    /// `wf_deleted` is guaranteed to acquire `self.queue` and unlink the weak
    /// back-pointer before `wf` is freed.
    pub(crate) fn bind_worker_factory(
        &self,
        wf: &object::ObRef<crate::executive::tp::WorkerFactory>,
    ) {
        assert!(
            core::ptr::eq(core::ptr::from_ref(self), wf.iocp_ref().as_ptr()),
            "WorkerFactory bound to foreign IoCompletion"
        );
        let mut guard = self.queue.lock();
        let (q, witness) = guard.split_mut();
        q.worker_factory = Some(object::Weak::new(wf, witness));
    }

    /// Unbind `wf` from `self` during `WorkerFactory` teardown.
    pub(crate) fn unbind_worker_factory(&self, wf: &crate::executive::tp::WorkerFactory) {
        let addr = core::ptr::from_ref(wf).addr();
        let mut q = self.queue.lock();
        if q.worker_factory.is_some_and(|w| w.matches_addr(addr)) {
            q.worker_factory = None;
        }
    }

    /// Post a completion packet onto `self` (safe at `<= DISPATCH_LEVEL`, e.g.
    /// from `NtSetIoCompletion` or `WaitCompletionPacket` firing).
    pub(crate) fn post(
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
        let wf_ref = q.worker_factory.and_then(|wf| {
            // SAFETY: `worker_factory` was minted for `self.queue` and is
            // cleared in `wf_deleted` under `self.queue` before teardown.
            unsafe { wf.upgrade(q.witness()) }
        });
        drop(q);
        self.sync_ready();
        if let Some(wf) = wf_ref {
            crate::executive::tp::on_iocp_packet(wf);
        }
        STATUS_SUCCESS
    }

    /// Make `ready` say whether a packet is queued. Called after every
    /// change to `queue`, outside its lock: the dispatcher lock the event
    /// takes is outside the ranked locks, so the event cannot be written
    /// while `queue` is held.
    ///
    /// The event is written from one reading of the queue, and the queue
    /// read again. If it changed in between, the event is written again.
    /// Whichever caller writes the event last has then seen the queue
    /// agree with what it wrote, and a later change brings its own call:
    /// the event is not left signaled over an empty queue, where a wait on
    /// the port's handle would be satisfied for ever, nor clear over a
    /// packet.
    fn sync_ready(&self) {
        loop {
            let queued = !self.queue.lock().packets.is_empty();
            if queued {
                // SAFETY: `self.ready` is an initialized `KEVENT` inside `self`.
                unsafe { wait::set_event_raw(self.ready.as_ptr(), 0) };
            } else {
                // SAFETY: as above.
                unsafe { wait::clear_event_raw(self.ready.as_ptr()) };
            }
            if self.queue.lock().packets.is_empty() != queued {
                break;
            }
        }
    }

    /// Current queue depth of `self`.
    pub(crate) fn depth(&self) -> u32 {
        u32::try_from(self.queue.lock().packets.len()).unwrap_or(u32::MAX)
    }

    /// Dispatcher header of `self`'s notification event (signaled while non-empty).
    pub(crate) fn ready_event(&self) -> *mut nk_ntabi::ke::DISPATCHER_HEADER {
        self.ready.as_ptr().cast()
    }

    /// Non-blocking pop of up to `out.len()` completion packets from `self`.
    pub(crate) fn try_pop(&self, out: &mut [FileIoCompletionInformation]) -> usize {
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
                key_context: UserVa::from_usize(pkt.key),
                apc_context: UserVa::from_usize(pkt.apc_context),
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
            self.sync_ready();
        }
        seh::for_each_drop_on_unwind(minis.into_iter(), |mp| {
            // SAFETY: `mp` came from `post_with_mini` and is finished outside the queue lock.
            unsafe { finish_mini_packet(mp) };
        });
        n
    }

    /// Dequeue up to `out.len()` completion packets from `self`, blocking until
    /// at least one packet arrives, `timeout` expires, or an alert/user APC
    /// wakes an alertable wait.
    pub(crate) fn remove_ex(
        &self,
        out: &mut [FileIoCompletionInformation],
        timeout: Option<i64>,
        alertable: bool,
        mode: crate::syscall::capture::PreviousMode,
    ) -> Result<Removed, NtError> {
        if out.is_empty() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let deadline = timeout.map(|due| {
            if due == 0 {
                0i64
            } else {
                nk_kcore::wait::deadline(due, crate::kcore::time::system_time())
            }
        });
        loop {
            let popped = self.try_pop(out);
            if popped > 0 {
                return Ok(Removed::Packets(popped));
            }
            if deadline == Some(0) {
                return Ok(Removed::Unsatisfied(NtSuccess::TIMEOUT));
            }
            // SAFETY: `self.ready` is a live `KEVENT`.
            let st = unsafe {
                wait::wait_as(Some(self.ready_event()), deadline, mode, alertable) as NTSTATUS
            };
            match NtSuccess::from_status(st)? {
                NtSuccess::SUCCESS => {}
                ended => return Ok(Removed::Unsatisfied(ended)),
            }
        }
    }
}

/// How [`IoCompletion::remove_ex`] ended.
pub(crate) enum Removed {
    /// With this many packets.
    Packets(usize),
    /// Without one: the time ran out, or an alert or a user APC ended the
    /// wait. The service returns this status, which is not an error:
    /// `GetQueuedCompletionStatusEx` tells a time-out from a failure by it.
    Unsatisfied(NtSuccess),
}

/// [`NtCreateIoCompletion`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntcreateiocompletion).
pub(crate) fn create_io_completion(
    rq: &Requestor<'_>,
    io_completion_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    number_of_concurrent_threads: u32,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let (root, name, attrs) = match oa.as_ref() {
        Some(a) => (
            a.root(),
            a.name().map(|n| n.to_vec()).unwrap_or_default(),
            a.attributes(),
        ),
        None => (core::ptr::null_mut(), alloc::vec::Vec::new(), 0),
    };
    let sd = crate::security::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::IO_COMPLETION_TYPE.generic_mapping_copy(),
        rq,
    )?;
    let held = IoCompletion::create(&name, number_of_concurrent_threads)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    if let Some(ref sd_bytes) = sd
        && !crate::object::security::set_typed(&held, sd_bytes)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }

    let inserted = if !name.is_empty() {
        let start =
            crate::object::resolve_namespace_root(nk_ntabi::ob::Handle::from_raw(root), false, rq)?;
        let permanent = (attrs & OBJ_PERMANENT) != 0;
        let open_if = (attrs & OBJ_OPENIF) != 0;
        crate::object::insert_named_typed(start.as_ref(), &name, held, permanent, open_if, rq)?
    } else {
        crate::object::Inserted::unnamed(held)
    };

    let (target_ref, granted, existed) = inserted.authorize_or_resolve(
        desired_access,
        rq,
        (attrs & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0,
    )?;
    let kernel_handle = handle::is_kernel_handle_open(rq, attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &target_ref,
        granted,
        Attributes {
            inherit: (attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(io_completion_handle)?;
    target_ref.commit();
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtOpenIoCompletion`: open an existing named I/O completion port.
pub(crate) fn open_io_completion(
    rq: &Requestor<'_>,
    io_completion_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let name = oa.into_name().unwrap_or_default();
    if name.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
    }
    let (found, granted) = crate::object::open_by_name_typed::<IoCompletion>(
        nk_ntabi::ob::Handle::from_raw(root),
        &name,
        oa_attrs,
        desired_access,
        rq,
    )?;
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &found,
        granted,
        Attributes {
            inherit: (oa_attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(io_completion_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetIoCompletion`: post a completion packet to `io_completion_handle`.
pub(crate) fn set_io_completion(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    key_context: UserVa,
    apc_context: UserVa,
    io_status: NTSTATUS,
    io_status_information: usize,
) -> NtResult {
    let held = handle::lookup::<IoCompletion, IoCompletionModifyState>(io_completion_handle, rq)?;
    NtSuccess::from_status(held.post(
        key_context.addr(),
        apc_context.addr(),
        io_status,
        io_status_information,
    ))
}

/// `NtSetIoCompletionEx`: post a completion packet (accepting an optional
/// reserve packet handle).
pub(crate) fn set_io_completion_ex(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    _io_completion_packet_handle: Handle,
    key_context: UserVa,
    apc_context: UserVa,
    io_status: NTSTATUS,
    io_status_information: usize,
) -> NtResult {
    set_io_completion(
        rq,
        io_completion_handle,
        key_context,
        apc_context,
        io_status,
        io_status_information,
    )
}

/// `NtQueryIoCompletion`: query queue depth (`IoCompletionBasicInformation` = class 0, 4 bytes).
pub(crate) fn query_io_completion(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    class: u32,
    mut information: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if class != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    return_length.write_opt(4u32)?;
    if length < 4 {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let held = handle::lookup::<IoCompletion, IoCompletionQueryState>(io_completion_handle, rq)?;
    let d = held.depth();
    information.write(d)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtRemoveIoCompletion`: dequeue one packet from `io_completion_handle`.
pub(crate) fn remove_io_completion(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    key_context: UserOut<'_, UserVa>,
    apc_context: UserOut<'_, UserVa>,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    let timeout_val = timeout.read_opt()?;
    let held = handle::lookup::<IoCompletion, IoCompletionModifyState>(io_completion_handle, rq)?;
    let mut entry = [FileIoCompletionInformation::ZERO];
    if let Removed::Unsatisfied(ended) =
        held.remove_ex(&mut entry, timeout_val, false, rq.mode())?
    {
        return Ok(ended);
    }
    key_context.write(entry[0].key_context)?;
    apc_context.write(entry[0].apc_context)?;
    io_status_block.write_iosb(IO_STATUS_BLOCK {
        Status: entry[0].status,
        Information: entry[0].information,
    })?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtRemoveIoCompletionEx`: batch-dequeue up to `count` packets from `io_completion_handle`.
pub(crate) fn remove_io_completion_ex(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    mut io_completion_information: UserOutBuf<'_>,
    count: u32,
    num_entries_removed: UserOut<'_, u32>,
    timeout: UserIn<'_, i64>,
    alertable: u8,
) -> NtResult {
    if count == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let capped = (count as usize).min(64);
    let timeout_val = timeout.read_opt()?;
    let held = handle::lookup::<IoCompletion, IoCompletionModifyState>(io_completion_handle, rq)?;
    let mut entries = [FileIoCompletionInformation::ZERO; 64];
    let n = match held.remove_ex(
        &mut entries[..capped],
        timeout_val,
        alertable != 0,
        rq.mode(),
    )? {
        Removed::Packets(n) => n,
        Removed::Unsatisfied(ended) => {
            // Windows 10 counts one entry when the wait ends without one.
            num_entries_removed.write(1)?;
            return Ok(ended);
        }
    };
    let src = FileIoCompletionInformation::as_bytes_slice(&entries[..n]);
    io_completion_information.copy_from_slice(src)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "n <= entries.len() (64), fits in u32"
    )]
    let removed = n as u32;
    num_entries_removed.write(removed)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`IoSetIoCompletion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/):
/// post a completion packet onto an `IO_COMPLETION_TYPE` object from kernel mode.
///
/// # Safety
/// `io_completion` must be a live `IO_COMPLETION_TYPE` object pointer.
pub(crate) unsafe extern "C" fn IoSetIoCompletion(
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
    // SAFETY: per the contract; `borrow_verified` validates `IO_COMPLETION_TYPE`.
    let Some(iocp) = (unsafe { object::ObRef::<IoCompletion>::borrow_verified(io_completion) })
    else {
        crate::debug::bugcheck(format_args!(
            "IoSetIoCompletion: {io_completion:p} is not a live IO_COMPLETION_TYPE object"
        ));
    };
    iocp.post(
        key_context.addr(),
        apc_context.addr(),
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
pub(crate) unsafe extern "C" fn IoSetIoCompletionEx(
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
    // SAFETY: per the contract; `borrow_verified` validates `IO_COMPLETION_TYPE`.
    let Some(iocp) = (unsafe { object::ObRef::<IoCompletion>::borrow_verified(io_completion) })
    else {
        crate::debug::bugcheck(format_args!(
            "IoSetIoCompletionEx: {io_completion:p} is not a live IO_COMPLETION_TYPE object"
        ));
    };
    let mp_addr = if mini_packet.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
        unsafe { (*mini_packet).KeyContext = key_context };
        // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
        unsafe { (*mini_packet).ApcContext = apc_context };
        // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
        unsafe { (*mini_packet).IoStatus = io_status };
        // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
        unsafe { (*mini_packet).IoStatusInformation = io_status_information };
        mini_packet.expose_provenance()
    };
    // SAFETY: `iocp` is verified `IO_COMPLETION_TYPE` and `mp_addr` is live or 0.
    unsafe {
        iocp.post_with_mini(
            key_context.addr(),
            apc_context.addr(),
            io_status,
            io_status_information,
            mp_addr,
        )
    }
}

/// `IoAllocateMiniCompletionPacket`: allocate and initialize an
/// `IO_MINI_COMPLETION_PACKET_USER` (80 bytes, `PacketType = 4`, `Allocated = 1`).
///
/// # Safety
/// `callback`, when `Some`, is a valid WDK mini-completion callback that may be
/// invoked with `context` until freed.
pub(crate) unsafe extern "C" fn IoAllocateMiniCompletionPacket(
    callback: Option<nk_ntabi::io::PIO_MINI_COMPLETION_PACKET_CALLBACK>,
    context: *mut c_void,
) -> *mut nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER {
    let Ok(mut block) = crate::memory::pool::PoolBlock::try_alloc_zeroed(
        size_of::<nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER>(),
        TAG_MINI_PACKET,
    ) else {
        return core::ptr::null_mut();
    };
    let mp = block
        .as_mut_ptr()
        .cast::<nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER>();
    // SAFETY: `mp` is fresh zeroed pool storage of exact `IO_MINI_COMPLETION_PACKET_USER` size.
    unsafe { (*mp).PacketType = IO_MINI_COMPLETION_PACKET_TYPE };
    // SAFETY: `mp` is fresh zeroed pool storage of exact `IO_MINI_COMPLETION_PACKET_USER` size.
    unsafe { (*mp).MiniPacketCallback = DriverFn::new(callback) };
    // SAFETY: `mp` is fresh zeroed pool storage of exact `IO_MINI_COMPLETION_PACKET_USER` size.
    unsafe { (*mp).Context = context };
    // SAFETY: `mp` is fresh zeroed pool storage of exact `IO_MINI_COMPLETION_PACKET_USER` size.
    unsafe { (*mp).Allocated = 1 };
    block
        .into_raw()
        .cast::<nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER>()
}

/// `IoInitializeMiniCompletionPacket`: initialize a caller-embedded
/// `IO_MINI_COMPLETION_PACKET_USER` (`PacketType = 4`, `Allocated = 0`).
///
/// # Safety
/// `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER` storage.
pub(crate) unsafe extern "C" fn IoInitializeMiniCompletionPacket(
    mini_packet: *mut nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER,
    callback: Option<nk_ntabi::io::PIO_MINI_COMPLETION_PACKET_CALLBACK>,
    context: *mut c_void,
) {
    if mini_packet.is_null() {
        return;
    }
    // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
    unsafe { (*mini_packet).PacketType = IO_MINI_COMPLETION_PACKET_TYPE };
    // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
    unsafe { (*mini_packet).MiniPacketCallback = DriverFn::new(callback) };
    // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
    unsafe { (*mini_packet).Context = context };
    // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
    unsafe { (*mini_packet).Allocated = 0 };
}

/// `IoFreeMiniCompletionPacket`: clear callback and release a pool-allocated
/// mini completion packet returned by [`IoAllocateMiniCompletionPacket`].
///
/// # Safety
/// `mini_packet` is null or a live `IO_MINI_COMPLETION_PACKET_USER`.
pub(crate) unsafe extern "C" fn IoFreeMiniCompletionPacket(
    mini_packet: *mut nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER,
) {
    if mini_packet.is_null() {
        return;
    }
    // SAFETY: caller guarantees non-null `mini_packet` points to a live `IO_MINI_COMPLETION_PACKET_USER`.
    unsafe { (*mini_packet).MiniPacketCallback = DriverFn::NULL };
    // SAFETY: caller guarantees non-null `mini_packet` points to a live `IO_MINI_COMPLETION_PACKET_USER`.
    let allocated = unsafe { (*mini_packet).Allocated };
    if allocated != 0 {
        // SAFETY: `mini_packet` was pool-allocated by `IoAllocateMiniCompletionPacket` and is no longer referenced.
        drop(unsafe { crate::memory::pool::PoolBlock::adopt(mini_packet.cast()) });
    }
}
