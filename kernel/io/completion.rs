//! I/O Completion Ports (`IO_COMPLETION_TYPE`): FIFO packet queues supporting
//! `NtCreateIoCompletion`, `NtOpenIoCompletion`, `NtSetIoCompletion(Ex)`,
//! `NtQueryIoCompletion`, and `NtRemoveIoCompletion(Ex)`.

#![allow(non_snake_case)]

pub(super) use crate::kcore::seh::{self, DriverCall, Guard};
pub(super) use crate::kcore::spinlock::{Rank, SpinLock};
pub(super) use crate::kcore::wait;
use crate::memory::pool::PoolArc;
pub(super) use crate::object::{handle, object};
pub(super) use crate::syscall::capture::{Requestor, UserVa};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
pub(super) use core::ffi::c_void;
use core::pin::Pin;
pub(super) use nk_ntabi::ke::KEVENT;
pub(super) use nk_ntabi::ob::Handle;
pub(super) use nk_ntabi::status::*;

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

pub(super) const TAG_MINI_PACKET: u32 = u32::from_le_bytes(*b"IoMp");
pub(super) const IO_MINI_COMPLETION_PACKET_TYPE: u32 = 4;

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

/// Shared handle to a pinned notification event used by a blocked
/// `remove_ex` waiter so `post_with_mini` can hand off a packet directly
/// without signaling `IoCompletion.ready`.
type WaiterEvent = PoolArc<Pin<Box<wait::Event>>>;

/// Inner queue, direct remover-waiter handoff queues, active concurrency
/// tracking, and optional bound `WORKER_FACTORY_TYPE` weak reference protected
/// by `IoCompletion.queue` (`Rank::IoCompletion`).
struct QueueState {
    packets: VecDeque<Packet>,
    /// Blocked `remove_ex` callers awaiting direct packet handoff.
    waiters: VecDeque<(u64, WaiterEvent)>,
    /// Packets handed directly to a woken remover, keyed by waiter token.
    handed: Vec<(u64, Packet)>,
    next_waiter: u64,
    /// Number of currently runnable worker threads holding a concurrency slot
    /// on this port (decremented while a worker blocks in a wait, restored on
    /// wakeup; guarded by `QUEUE_ATTACH_LOCK -> self.queue`).
    active_count: u32,
    /// Threads currently associated with this port (both runnable and blocked),
    /// detached on thread exit, queue switch, or `IoCompletion::deleted`.
    active_threads: Vec<crate::kcore::queue::QueueThread>,
    /// Lock-witnessed weak reference to a bound `WorkerFactory` (`None` if
    /// unbound). Cleared in `wf_deleted` before `WorkerFactory` drops its
    /// `iocp: ObRef`.
    worker_factory: Option<object::Weak<crate::executive::tp::WorkerFactory, QueueState>>,
}

/// Concurrency operations table registered with `kcore::queue` for threads
/// actively servicing an [`IoCompletion`] port.
static IOCP_CONCURRENCY_OPS: crate::kcore::queue::ConcurrencyOps =
    crate::kcore::queue::ConcurrencyOps {
        on_block: iocp_on_block,
        on_unblock: iocp_on_unblock,
        on_detach: iocp_on_detach,
        wake: iocp_wake_waiter,
    };

/// If a waiting remover can now run under `concurrency` and a packet is queued,
/// pop both, record the handoff in `q.handed`, and return the waiter event as
/// an opaque `PoolArc::into_raw` wake token.
fn try_dispatch_waiter_locked(q: &mut QueueState, concurrency: u32) -> usize {
    let in_flight = q
        .active_count
        .saturating_add(u32::try_from(q.handed.len()).unwrap_or(u32::MAX));
    if q.packets.is_empty() || q.waiters.is_empty() || in_flight >= concurrency {
        return 0;
    }
    if q.handed.try_reserve(1).is_err() {
        return 0;
    }
    if let (Some(pkt), Some((tok, ev))) = (q.packets.pop_front(), q.waiters.pop_front()) {
        q.handed.push((tok, pkt));
        PoolArc::into_raw(ev).expose_provenance()
    } else {
        0
    }
}

/// # Safety
/// Called under `QUEUE_ATTACH_LOCK`; `queue` points to a live [`IoCompletion`].
unsafe fn iocp_on_block(queue: *mut c_void) -> usize {
    // SAFETY: `QUEUE_ATTACH_LOCK` prevents `IoCompletion::deleted` from freeing `queue`.
    let iocp = unsafe { &*queue.cast::<IoCompletion>() };
    let mut q = iocp.queue.lock();
    q.active_count = q.active_count.saturating_sub(1);
    try_dispatch_waiter_locked(&mut q, iocp.concurrency)
}

/// # Safety
/// Called under `QUEUE_ATTACH_LOCK`; `queue` points to a live [`IoCompletion`].
unsafe fn iocp_on_unblock(queue: *mut c_void) {
    // SAFETY: `QUEUE_ATTACH_LOCK` prevents `IoCompletion::deleted` from freeing `queue`.
    let iocp = unsafe { &*queue.cast::<IoCompletion>() };
    let mut q = iocp.queue.lock();
    q.active_count = q.active_count.saturating_add(1);
}

/// # Safety
/// Called under `QUEUE_ATTACH_LOCK`; `queue` points to a live [`IoCompletion`].
unsafe fn iocp_on_detach(
    queue: *mut c_void,
    th: crate::kcore::queue::QueueThread,
    slot_held: bool,
) -> usize {
    // SAFETY: `QUEUE_ATTACH_LOCK` prevents `IoCompletion::deleted` from freeing `queue`.
    let iocp = unsafe { &*queue.cast::<IoCompletion>() };
    let mut q = iocp.queue.lock();
    if let Some(pos) = q.active_threads.iter().position(|&t| t == th) {
        q.active_threads.swap_remove(pos);
    }
    if slot_held {
        q.active_count = q.active_count.saturating_sub(1);
        try_dispatch_waiter_locked(&mut q, iocp.concurrency)
    } else {
        0
    }
}

/// # Safety
/// `token` is a non-zero raw `PoolArc<Pin<Box<wait::Event>>>` address produced
/// by [`try_dispatch_waiter_locked`]; called with zero locks held.
unsafe fn iocp_wake_waiter(token: usize) {
    let ptr = core::ptr::with_exposed_provenance::<Pin<Box<wait::Event>>>(token);
    // SAFETY: `token` came from `PoolArc::into_raw(ev)` in `try_dispatch_waiter_locked`.
    let ev = unsafe { PoolArc::from_raw(ptr) };
    (*ev).as_ref().set();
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
    let drained: Vec<Packet> = {
        let mut attach = crate::kcore::queue::lock_attach();
        // SAFETY: `iocp` is a live `IoCompletion` with exclusive access during deletion.
        let mut q = unsafe { (*iocp).queue.lock() };
        for th in q.active_threads.drain(..) {
            // SAFETY: `th` was tracked in `active_threads` and detached on exit
            // under `QUEUE_ATTACH_LOCK`, so it is live while `attach` is held.
            unsafe {
                crate::kcore::queue::detach_external_thread_locked(&mut attach, th, iocp.cast());
            }
        }
        q.active_count = 0;
        let mut out: Vec<Packet> = q.packets.drain(..).collect();
        out.extend(q.handed.drain(..).map(|(_, pkt)| pkt));
        out
    };
    seh::for_each_drop_on_unwind(drained.into_iter(), |pkt| {
        // SAFETY: `pkt.mini_packet` is 0 or a live `IO_MINI_COMPLETION_PACKET_USER`.
        unsafe { finish_mini_packet(pkt.mini_packet) };
    });
    // SAFETY: `iocp` has zero remaining references and is ready to be dropped in place.
    unsafe { core::ptr::drop_in_place(iocp) };
}

impl IoCompletion {
    /// Allocate and initialize a new `IoCompletion` body (named or unnamed).
    pub(super) fn create(name: Option<&[u16]>, concurrency: u32) -> Option<object::ObRef<Self>> {
        let effective_concurrency = if concurrency == 0 {
            u32::try_from(crate::kcore::smp::online_count().max(1)).unwrap_or(u32::MAX)
        } else {
            concurrency
        };
        let init = object::InitPinned::infallible(
            Self {
                ready: object::Opaque::zeroed(),
                queue: SpinLock::new(
                    Rank::IoCompletion,
                    QueueState {
                        packets: VecDeque::new(),
                        waiters: VecDeque::new(),
                        handed: Vec::new(),
                        next_waiter: 1,
                        active_count: 0,
                        active_threads: Vec::new(),
                        worker_factory: None,
                    },
                ),
                concurrency: effective_concurrency,
            },
            |placed| {
                placed.init_event(|c| &c.ready, 0 /* NotificationEvent */, 0);
                Ok(())
            },
        );
        match name {
            Some(name) => object::create_named_in_place(name, init),
            None => object::create_in_place(init),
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
    pub(super) unsafe fn post_with_mini(
        &self,
        key: usize,
        apc_context: usize,
        status: NTSTATUS,
        information: usize,
        mini_packet: usize,
    ) -> NTSTATUS {
        let pkt = Packet {
            key,
            apc_context,
            status,
            information,
            mini_packet,
        };
        let mut q = self.queue.lock();
        // If a thread is blocked in `remove_ex` and active concurrency is below
        // `self.concurrency`, hand the packet directly to it without touching
        // `packets` or signaling `ready` (so a wait on the port's handle is not
        // spuriously satisfied by a packet another thread already claimed).
        let in_flight = q
            .active_count
            .saturating_add(u32::try_from(q.handed.len()).unwrap_or(u32::MAX));
        if !q.waiters.is_empty() && in_flight < self.concurrency {
            if q.handed.try_reserve(1).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            if let Some((tok, ev)) = q.waiters.pop_front() {
                q.handed.push((tok, pkt));
                drop(q);
                (*ev).as_ref().set();
                return STATUS_SUCCESS;
            }
        }
        if q.packets.try_reserve(1).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        q.packets.push_back(pkt);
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

    /// Dequeue up to `out.len()` completion packets from `self`, enforcing
    /// `self.concurrency` (counting runnable associated workers and releasing
    /// slots whenever an active worker blocks in a wait, re-enters `remove_ex`,
    /// or exits).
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
        let self_ptr = core::ptr::from_ref(self).cast_mut().cast::<c_void>();
        let me = crate::kcore::queue::QueueThread::current();
        let deadline = timeout.map(|due| {
            if due == 0 {
                0i64
            } else {
                crate::lib::kcore::wait::deadline(due, crate::kcore::time::system_time())
            }
        });
        loop {
            let mut minis = Vec::new();
            minis
                .try_reserve(1)
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
            // Pre-allocate waiter event outside locks only when we may block.
            let ev_opt: Option<WaiterEvent> = if deadline == Some(0) {
                None
            } else {
                Some(PoolArc::try_new(
                    u32::from_le_bytes(*b"IocW"),
                    wait::Event::try_boxed(wait::EventKind::Notification, false)?,
                )?)
            };

            enum Step {
                Popped(usize, bool),
                ZeroTimeout,
                Wait(u64),
            }

            let (step, prior_wake, freed_slot_tok) = {
                let mut attach = crate::kcore::queue::lock_attach();
                let prior_wake =
                    crate::kcore::queue::detach_current_except_locked(&mut attach, self_ptr);
                let mut q = self.queue.lock();
                // Release our own active slot on `self` before attempting to
                // dequeue or wait, so re-entering `remove_ex` never self-throttles.
                if crate::kcore::queue::clear_current_external_locked(&mut attach, self_ptr) {
                    if let Some(th) = me
                        && let Some(pos) = q.active_threads.iter().position(|&t| t == th)
                    {
                        q.active_threads.swap_remove(pos);
                    }
                    q.active_count = q.active_count.saturating_sub(1);
                }
                let in_flight = q
                    .active_count
                    .saturating_add(u32::try_from(q.handed.len()).unwrap_or(u32::MAX));
                if !q.packets.is_empty() && in_flight < self.concurrency {
                    if me.is_some() && q.active_threads.try_reserve(1).is_err() {
                        let wake_tok = try_dispatch_waiter_locked(&mut q, self.concurrency);
                        drop(q);
                        drop(attach);
                        prior_wake.deliver();
                        if wake_tok != 0 {
                            // SAFETY: `wake_tok` came from `try_dispatch_waiter_locked`.
                            unsafe { iocp_wake_waiter(wake_tok) };
                        }
                        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                    }
                    let mut n = 0usize;
                    while n < out.len() {
                        let Some(front) = q.packets.front() else {
                            break;
                        };
                        if front.mini_packet != 0 && minis.try_reserve(1).is_err() {
                            if n == 0 {
                                let wake_tok = try_dispatch_waiter_locked(&mut q, self.concurrency);
                                drop(q);
                                drop(attach);
                                prior_wake.deliver();
                                if wake_tok != 0 {
                                    // SAFETY: `wake_tok` came from `try_dispatch_waiter_locked`.
                                    unsafe { iocp_wake_waiter(wake_tok) };
                                }
                                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                            }
                            break;
                        }
                        let Some(pkt) = q.packets.pop_front() else {
                            break;
                        };
                        out[n] = packet_to_info(&pkt);
                        if pkt.mini_packet != 0 {
                            minis.push(pkt.mini_packet);
                        }
                        n += 1;
                    }
                    if let Some(th) = me {
                        q.active_count = q.active_count.saturating_add(1);
                        q.active_threads.push(th);
                        // SAFETY: `self_ptr` stays live until `IoCompletion::deleted`
                        // detaches all `active_threads` under `QUEUE_ATTACH_LOCK`.
                        let _ = unsafe {
                            crate::kcore::queue::attach_external_locked(
                                &mut attach,
                                self_ptr,
                                &IOCP_CONCURRENCY_OPS,
                            )
                        };
                    }
                    let became_empty = q.packets.is_empty();
                    (Step::Popped(n, became_empty), prior_wake, 0)
                } else if let Some(ref ev) = ev_opt {
                    if q.waiters.try_reserve(1).is_err() {
                        let wake_tok = try_dispatch_waiter_locked(&mut q, self.concurrency);
                        drop(q);
                        drop(attach);
                        prior_wake.deliver();
                        if wake_tok != 0 {
                            // SAFETY: `wake_tok` came from `try_dispatch_waiter_locked`.
                            unsafe { iocp_wake_waiter(wake_tok) };
                        }
                        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                    }
                    let tok = q.next_waiter;
                    q.next_waiter = q.next_waiter.wrapping_add(1);
                    q.waiters.push_back((tok, ev.clone()));
                    let wake_tok = try_dispatch_waiter_locked(&mut q, self.concurrency);
                    (Step::Wait(tok), prior_wake, wake_tok)
                } else {
                    let wake_tok = try_dispatch_waiter_locked(&mut q, self.concurrency);
                    (Step::ZeroTimeout, prior_wake, wake_tok)
                }
            };
            prior_wake.deliver();
            if freed_slot_tok != 0 {
                // SAFETY: `freed_slot_tok` came from `try_dispatch_waiter_locked`.
                unsafe { iocp_wake_waiter(freed_slot_tok) };
            }

            let reg = match step {
                Step::Popped(n, became_empty) => {
                    if became_empty {
                        self.sync_ready();
                    }
                    seh::for_each_drop_on_unwind(minis.into_iter(), |mp| {
                        // SAFETY: `mp` came from `post_with_mini` and is finished outside locks.
                        unsafe { finish_mini_packet(mp) };
                    });
                    return Ok(Removed::Packets(n));
                }
                Step::ZeroTimeout => return Ok(Removed::Unsatisfied(NtSuccess::TIMEOUT)),
                Step::Wait(tok) => tok,
            };

            let ev = ev_opt.as_ref().expect("ev_opt is Some when Step::Wait");
            let st = (*ev).as_ref().wait_as(deadline, mode, alertable) as NTSTATUS;
            let mut handed_pkt = None;
            let mut n = 0usize;
            let mut became_empty = false;
            let (prior_wake, attach_wake) = {
                let mut attach = crate::kcore::queue::lock_attach();
                // Detach any queue a kernel APC may have attached during
                // `wait_as` BEFORE acquiring `self.queue` (preserving
                // `Rank::QueueAttach -> Rank::DispatcherObject / Rank::IoCompletion`).
                let prior_wake =
                    crate::kcore::queue::detach_current_except_locked(&mut attach, self_ptr);
                let mut q = self.queue.lock();
                if let Some(pos) = q.handed.iter().position(|(t, _)| *t == reg) {
                    let (_, pkt) = q.handed.swap_remove(pos);
                    handed_pkt = Some(pkt);
                } else if let Some(pos) = q.waiters.iter().position(|(t, _)| *t == reg) {
                    q.waiters.remove(pos);
                }
                let attach_wake = if let Some(pkt) = handed_pkt {
                    out[0] = packet_to_info(&pkt);
                    if pkt.mini_packet != 0 {
                        minis.push(pkt.mini_packet);
                    }
                    n = 1;
                    while n < out.len() {
                        let Some(front) = q.packets.front() else {
                            break;
                        };
                        if front.mini_packet != 0 && minis.try_reserve(1).is_err() {
                            break;
                        }
                        let Some(more) = q.packets.pop_front() else {
                            break;
                        };
                        out[n] = packet_to_info(&more);
                        if more.mini_packet != 0 {
                            minis.push(more.mini_packet);
                        }
                        n += 1;
                    }
                    became_empty = q.packets.is_empty();
                    if let Some(th) = me {
                        // Guard against a kernel APC having attached `self_ptr`
                        // during `wait_as` so `active_threads` / `active_count`
                        // never duplicate `th`.
                        if crate::kcore::queue::clear_current_external_locked(&mut attach, self_ptr)
                        {
                            if let Some(pos) = q.active_threads.iter().position(|&t| t == th) {
                                q.active_threads.swap_remove(pos);
                            }
                            q.active_count = q.active_count.saturating_sub(1);
                        }
                        if q.active_threads.try_reserve(1).is_ok() {
                            q.active_count = q.active_count.saturating_add(1);
                            q.active_threads.push(th);
                            // SAFETY: `self_ptr` stays live until `IoCompletion::deleted`
                            // detaches all `active_threads` under `QUEUE_ATTACH_LOCK`;
                            // any non-`self_ptr` queue was detached before `self.queue`.
                            unsafe {
                                crate::kcore::queue::attach_external_locked(
                                    &mut attach,
                                    self_ptr,
                                    &IOCP_CONCURRENCY_OPS,
                                )
                            }
                        } else {
                            crate::kcore::queue::QueueWake::None
                        }
                    } else {
                        crate::kcore::queue::QueueWake::None
                    }
                } else {
                    crate::kcore::queue::QueueWake::None
                };
                (prior_wake, attach_wake)
            };
            prior_wake.deliver();
            attach_wake.deliver();
            if n > 0 {
                if became_empty {
                    self.sync_ready();
                }
                seh::for_each_drop_on_unwind(minis.into_iter(), |mp| {
                    // SAFETY: `mp` came from `post_with_mini` and is finished outside locks.
                    unsafe { finish_mini_packet(mp) };
                });
                return Ok(Removed::Packets(n));
            }
            match NtSuccess::from_status(st)? {
                NtSuccess::SUCCESS => {}
                ended => return Ok(Removed::Unsatisfied(ended)),
            }
        }
    }
}

fn packet_to_info(pkt: &Packet) -> FileIoCompletionInformation {
    FileIoCompletionInformation {
        key_context: UserVa::from_usize(pkt.key),
        apc_context: UserVa::from_usize(pkt.apc_context),
        status: pkt.status,
        _pad: 0,
        information: pkt.information,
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

/// Core implementation of `NtQueryIoCompletion`.
pub(super) fn query_io_completion_core(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
) -> Result<u32, NtError> {
    let held = handle::lookup::<IoCompletion, IoCompletionQueryState>(io_completion_handle, rq)?;
    Ok(held.depth())
}

/// Core implementation of `NtRemoveIoCompletion`.
pub(super) fn remove_io_completion_core(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    timeout_val: Option<i64>,
) -> Result<Result<FileIoCompletionInformation, NtSuccess>, NtError> {
    let held = handle::lookup::<IoCompletion, IoCompletionModifyState>(io_completion_handle, rq)?;
    let mut entry = [FileIoCompletionInformation::ZERO];
    match held.remove_ex(&mut entry, timeout_val, false, rq.mode())? {
        Removed::Packets(_) => Ok(Ok(entry[0])),
        Removed::Unsatisfied(ended) => Ok(Err(ended)),
    }
}

/// Core implementation of `NtRemoveIoCompletionEx`.
pub(super) fn remove_io_completion_ex_core(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    capped: usize,
    timeout_val: Option<i64>,
    alertable: bool,
) -> Result<Result<([FileIoCompletionInformation; 64], usize), NtSuccess>, NtError> {
    let held = handle::lookup::<IoCompletion, IoCompletionModifyState>(io_completion_handle, rq)?;
    let mut entries = [FileIoCompletionInformation::ZERO; 64];
    match held.remove_ex(&mut entries[..capped], timeout_val, alertable, rq.mode())? {
        Removed::Packets(n) => Ok(Ok((entries, n))),
        Removed::Unsatisfied(ended) => Ok(Err(ended)),
    }
}
