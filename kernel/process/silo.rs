//! Silos: there is one, the host, and it is spelled null.
//!
//! A silo is a job that isolates what runs in it (a container). NK has
//! no jobs, so the only silo is the host silo, which Windows too names
//! by a null pointer. What drivers do with silos is nonetheless real
//! here, for that one silo:
//!
//! - a thread can be attached to a silo, which is one field of the
//!   thread (`ETHREAD.Silo`), as on Windows;
//! - drivers allocate slots and keep one context per slot in the host
//!   silo's storage. A context is an object; the storage holds a
//!   reference;
//! - a silo monitor is told when silos come and go. The host silo is
//!   there from the start, so a monitor that watches the host hears of
//!   it when the monitor starts, and of its end when the monitor is
//!   unregistered; no other silo is ever announced.
//!
//! A silo pointer that is not null names no silo: where Windows would
//! go on to read the job behind it, NK stops by name.
//!
//! Two locks (`doc/LOCKING.md`). The slots and the host's storage are
//! under a spin lock, held to read or change a word. Starting and
//! unregistering monitors is serialised by a mutex, held while the
//! monitor's callbacks run, as Windows holds its monitor lock; a mutex
//! also keeps kernel APCs off, like the critical region Windows calls
//! them in.

#![allow(non_snake_case)]

pub(super) use crate::executive::pushlock::{PassiveRank, RankedMutex};
pub(super) use crate::kcore::seh::{self, Guard};
pub(super) use crate::kcore::{Rank, SpinLock, thread};
pub(super) use crate::object::object;
pub(super) use core::ffi::c_void;
#[cfg(feature = "selftest")]
use nk_ntabi::silo::SILO_MONITOR_REGISTRATION;
pub(super) use nk_ntabi::silo::THREAD_NOT_ATTACHED;
pub(super) use nk_ntabi::status::*;
pub(super) use nk_ntabi::thread as thread_layout;
use nk_process::silo::{SLOTS, Slots};

/// Pool tag of silo monitors, Windows' own for them.
pub(super) const MONITOR_TAG: u32 = u32::from_le_bytes(*b"SilM");

/// `PagedPool` and `NonPagedPoolNx`: the pools a context may ask for.
pub(super) const PAGED_POOL: u32 = 1;
pub(super) const NON_PAGED_POOL_NX: u32 = 0x200;

/// Stop: `silo` is not null, and there is no silo but the host.
pub(super) fn no_such_silo(routine: &str, silo: usize) -> ! {
    crate::debug::bugcheck(format_args!(
        "{routine}: {silo:#x} is not a silo: there is none but the host silo, which is null"
    ))
}

/// The calling thread's `ETHREAD.Silo` (only in thread context).
pub(super) fn attached_for(cur: &thread::CurrentThread) -> *mut *mut c_void {
    thread::object_field!(cur.ptr(), thread_layout::SILO)
}

/// The calling thread's `ETHREAD.Silo`.
pub(super) fn attached() -> *mut *mut c_void {
    attached_for(&thread::CurrentThread::current())
}

/// The calling thread's owning process's `EPROCESS.ServerSilo` (always null on
/// NK). Anything else there is not NK's doing.
pub(super) fn process_server_silo(cur: &thread::CurrentThread, routine: &str) -> *mut c_void {
    let proc_slot = thread::object_field!(
        cur.ptr(),
        thread_layout::PROCESS,
        *mut super::process::Process
    );
    // SAFETY: `cur` is the running thread; read its owning `Process` pointer.
    let proc_ptr = unsafe { proc_slot.read() };
    // SAFETY: the running thread's owning `Process` is live (`SafeBody`).
    let found = unsafe { &*proc_ptr }.server_silo();
    if !found.is_null() {
        no_such_silo(routine, found.addr());
    }
    found
}

/// [`PsGetCurrentSilo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentsilo):
/// the silo the calling thread is attached to, or else the silo of its
/// process's job. The System process is in no job, so that is the host
/// silo: null. Outside thread context (DPC/ISR), Windows returns null.
/// Return the current thread's active silo (null for the host silo).
pub(crate) fn current_silo() -> *mut c_void {
    let Some(cur) = thread::CurrentThread::get() else {
        return core::ptr::null_mut();
    };
    // SAFETY: `cur` is the running thread; its `Silo` slot is thread-local.
    let silo = unsafe { attached_for(&cur).read() };
    if silo.addr() != THREAD_NOT_ATTACHED {
        return silo;
    }
    // NK implements regular job objects (`EPROCESS.Job`), not container silos;
    // processes in a regular job belong to the host silo (null).
    core::ptr::null_mut()
}

/// Zero container GUID for the host silo (`PsGetSiloContainerId`).
pub(super) static HOST_CONTAINER_ID: [u8; 16] = [0; 16];

/// Per-object key/value property store backing `Ps{Get,Set}{Thread,Job}Property`.
static PROPERTIES: SpinLock<alloc::vec::Vec<(usize, usize, object::ObRef<object::Untyped>)>> =
    SpinLock::new(Rank::TableLeaf, alloc::vec::Vec::new());

/// Remove all properties attached to `object_addr` when the object is deleted,
/// releasing the OB reference held on each stored property value.
pub(crate) fn clear_properties(object_addr: usize) {
    loop {
        let removed = {
            let mut props = PROPERTIES.lock();
            props
                .iter()
                .position(|&(obj, _, _)| obj == object_addr)
                .map(|pos| props.swap_remove(pos).2)
        };
        let Some(val) = removed else { break };
        drop(val);
    }
}

pub(super) fn get_property(obj: usize, key_id: usize) -> *mut c_void {
    if obj == 0 {
        return core::ptr::null_mut();
    }
    let props = PROPERTIES.lock();
    props
        .iter()
        .find(|&&(o, k, _)| o == obj && k == key_id)
        .map_or(core::ptr::null_mut(), |(_, _, val)| {
            // Windows `PsGet{Thread,Job}Property` hands the caller an OB
            // reference that it later releases via `ObDereferenceObject`.
            val.clone().into_raw().cast()
        })
}

/// # Safety
/// `value` is null or a live OB-managed object that the caller holds a reference to.
pub(super) unsafe fn set_property(
    object: *mut c_void,
    key: *const c_void,
    value: *mut c_void,
) -> NTSTATUS {
    if object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (obj, k) = (object.addr(), key.addr());
    if value.is_null() {
        let removed = {
            let mut props = PROPERTIES.lock();
            props
                .iter()
                .position(|&(o, key_id, _)| o == obj && key_id == k)
                .map(|pos| props.swap_remove(pos).2)
        };
        drop(removed);
        return STATUS_SUCCESS;
    }
    let mut props = PROPERTIES.lock();
    if props.iter().any(|&(o, key_id, _)| o == obj && key_id == k) {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    if props.try_reserve(1).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: caller guarantees `value` is a live OB-managed object; take the
    // property store's RAII reference.
    let owned = unsafe { object::ObRef::new(value.cast()) };
    props.push((obj, k, owned));
    STATUS_SUCCESS
}

// ---- contexts and slots -------------------------------------------------

/// What NK keeps about a silo context, in front of the object
/// (`ob::object::own_record`): the silo it was made for and the
/// driver's routine to call when it goes.
#[repr(C)]
pub(super) struct ContextRecord {
    pub(super) silo: *mut c_void,
    pub(super) cleanup: usize,
}

/// How much room that takes.
pub(crate) const CONTEXT_RECORD: usize = size_of::<ContextRecord>();

/// Whether `body` is a silo context.
///
/// # Safety
/// `body` is an object-manager object.
pub(super) unsafe fn is_context(body: *mut u8) -> bool {
    // SAFETY: per the contract.
    let ty = unsafe { object::type_of(body) };
    core::ptr::eq(ty, &raw const object::SILO_CONTEXT_PAGED_TYPE)
        || core::ptr::eq(ty, &raw const object::SILO_CONTEXT_NONPAGED_TYPE)
}

/// The delete procedure of both context types: the driver's cleanup
/// routine is called with the context, once, before its memory goes.
///
/// # Safety
/// `body` is a silo context nothing refers to any more.
pub(crate) unsafe extern "C" fn context_deleted(body: *mut c_void) {
    // SAFETY: caller guarantees `body` is a silo context with a `ContextRecord` prefix.
    let rec_ptr = unsafe { object::own_record(body.cast()) }.cast::<ContextRecord>();
    // SAFETY: `PsCreateSiloContext` initialized this `ContextRecord` before exposing `body`.
    let record = unsafe { rec_ptr.read() };
    if record.cleanup != 0 {
        // SAFETY: `record.cleanup` is the driver's cleanup callback for this context.
        // An exception it lets out owes nothing: the context is left allocated, as on Windows.
        unsafe { seh::call(record.cleanup, [body.addr(), 0, 0, 0], &Guard::Nothing) };
    }
}

/// The slots, and what the host silo keeps in each: a context it holds
/// a reference to, or `None`.
pub(super) struct Host {
    pub(super) slots: Slots,
    pub(super) contexts: [Option<object::ObRef>; SLOTS],
}

pub(super) static HOST: SpinLock<Host> = SpinLock::new(
    Rank::Silo,
    Host {
        slots: Slots::new(),
        contexts: [const { None }; SLOTS],
    },
);

// ---- monitors -----------------------------------------------------------

/// A silo monitor: what `PsRegisterSiloMonitor` hands back, opaque to
/// the driver.
pub(super) struct Monitor {
    /// Its create callback has run for the silos there are.
    pub(super) started: bool,
    /// It watches the host silo.
    pub(super) monitor_host: bool,
    /// The slot allocated for it.
    pub(super) slot: u32,
    pub(super) create: usize,
    pub(super) terminate: usize,
}

/// The mutex that serialises starting and unregistering monitors.
pub(super) static MONITORS: RankedMutex = RankedMutex::new_uninit(PassiveRank::SiloMonitors);

/// Make the monitors' mutex. Once, before the first driver.
pub(crate) fn init() {
    MONITORS.init();
}

/// Call a monitor's callback for the host silo while the caller holds
/// `MONITORS` covered by `seh::drop_on_unwind`.
///
/// # Safety
/// `routine` is the driver's callback; `MONITORS` is held and SEH-covered.
pub(super) unsafe fn call_monitor(routine: usize) -> NTSTATUS {
    // SAFETY: per the contract; the host silo is the null argument, and
    // `MONITORS` is covered by the enclosing `seh::drop_on_unwind`.
    let raw = unsafe { seh::call(routine, [0, 0, 0, 0], &Guard::Nothing) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NTSTATUS return value occupies the low 32 bits of the return register"
    )]
    let status = raw as NTSTATUS;
    status
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;
    use crate::kcore::{mutex, wait};

    use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

    /// What the tests' callbacks saw: calls of each kind, the context the
    /// last cleanup was for, and whether a callback ran as it should.
    static CREATED: AtomicU32 = AtomicU32::new(0);
    static TERMINATED: AtomicU32 = AtomicU32::new(0);
    static CLEANED: AtomicU32 = AtomicU32::new(0);
    static LAST_CLEANED: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
    static WRONG: AtomicU32 = AtomicU32::new(0);
    /// The thread that starts and ends the monitor under test, and the
    /// status its create callback is to return.
    static STARTER: AtomicPtr<thread::Thread> = AtomicPtr::new(core::ptr::null_mut());
    static CREATE_STATUS: AtomicU32 = AtomicU32::new(0);

    /// A callback for the host silo runs on the thread that started or
    /// ended the monitor, at `PASSIVE_LEVEL`, with kernel APCs off.
    fn seen(silo: *mut c_void) {
        let starter = STARTER.load(Ordering::Acquire);
        if !silo.is_null()
            || crate::kcore::irql::current() != crate::kcore::irql::PASSIVE_LEVEL
            || (!starter.is_null() && starter.addr() != thread::current_id())
            || !mutex::apcs_disabled()
            || crate::process::exports::PsGetCurrentSilo() != silo
        {
            WRONG.fetch_add(1, Ordering::Relaxed);
        }
    }

    extern "C" fn on_create(silo: *mut c_void) -> NTSTATUS {
        seen(silo);
        CREATED.fetch_add(1, Ordering::AcqRel);
        CREATE_STATUS.load(Ordering::Acquire) as NTSTATUS
    }

    extern "C" fn on_terminate(silo: *mut c_void) {
        seen(silo);
        TERMINATED.fetch_add(1, Ordering::AcqRel);
    }

    extern "C" fn on_cleanup(context: *mut c_void) {
        LAST_CLEANED.store(context, Ordering::Release);
        CLEANED.fetch_add(1, Ordering::AcqRel);
    }

    fn counts() -> [u32; 3] {
        [
            CREATED.load(Ordering::Acquire),
            TERMINATED.load(Ordering::Acquire),
            CLEANED.load(Ordering::Acquire),
        ]
    }

    /// A context as a driver makes one; the status and the context.
    fn new_context(silo: *mut c_void, pool_type: u32, cleanup: bool) -> (NTSTATUS, *mut c_void) {
        let mut context = core::ptr::dangling_mut::<c_void>();
        let routine = if cleanup {
            on_cleanup as *mut c_void
        } else {
            core::ptr::null_mut()
        };
        // SAFETY: the result is a local; the routine takes a context.
        let status = unsafe {
            crate::process::exports::PsCreateSiloContext(
                silo,
                64,
                pool_type,
                routine,
                &raw mut context,
            )
        };
        (status, context)
    }

    fn permanent(slot: u32) -> (NTSTATUS, *mut c_void) {
        let mut found = core::ptr::dangling_mut::<c_void>();
        // SAFETY: the result is a local.
        let status = unsafe {
            crate::process::exports::PsGetPermanentSiloContext(
                core::ptr::null_mut(),
                slot,
                &raw mut found,
            )
        };
        (status, found)
    }

    /// What the silo routines say where there is no container: one silo,
    /// the host, spelled null; threads attach to it and detach; contexts
    /// are objects that are cleaned up with their last reference; slots
    /// are handed out and taken back. Returns the calls made.
    pub(crate) fn self_test() -> Result<u32, &'static str> {
        static PEER_STARTED_WITH: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
        fn peer(_: usize) {
            // SAFETY: null attaches this thread to the host silo.
            let previous = unsafe {
                crate::process::exports::PsAttachSiloToCurrentThread(core::ptr::null_mut())
            };
            PEER_STARTED_WITH.store(previous, Ordering::Release);
            // SAFETY: `previous` is the exact token returned by `PsAttachSiloToCurrentThread` above.
            unsafe { crate::process::exports::PsDetachSiloFromCurrentThread(previous) };
        }
        let host = core::ptr::null_mut::<c_void>();
        let mark = core::ptr::without_provenance_mut::<c_void>(THREAD_NOT_ATTACHED);
        if !crate::process::exports::PsGetCurrentSilo().is_null()
            || !crate::process::exports::PsGetCurrentServerSilo().is_null()
        {
            return Err("a system thread is not in the host silo, in no server silo");
        }
        if crate::process::exports::PsIsHostSilo(host) != 1
            || crate::process::exports::PsIsHostSilo(core::ptr::dangling_mut()) != 0
        {
            return Err("the host silo is not the null one");
        }
        let mut silo = core::ptr::dangling_mut::<c_void>();
        // SAFETY: null job is rejected without writing `silo`.
        if unsafe { crate::process::exports::PsGetJobSilo(host, &raw mut silo) }
            != STATUS_INVALID_PARAMETER
            || silo != core::ptr::dangling_mut()
        {
            return Err("no job was taken for a job, or the caller's pointer was written");
        }
        // A job in no silo, the only kind there is, has none to report.
        let mut job_h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: kernel-mode job creation and cleanup.
        let jst = unsafe {
            crate::syscall::zw::ZwCreateJobObject(&raw mut job_h, 0x001F_001F, core::ptr::null())
        };
        if jst != STATUS_SUCCESS {
            return Err("NtCreateJobObject failed in PsGetJobSilo test");
        }
        let jref = crate::object::handle::reference(job_h.as_u64(), Some(&object::JOB_TYPE));
        let _ = crate::object::handle::close(job_h.as_u64());
        let job_ob = jref
            .map_err(|_| "PsGetJobSilo test failed to ref job")?
            .downcast::<crate::process::job::Job>()
            .map_err(|_| "PsGetJobSilo test job ref wrong type")?;
        // SAFETY: `job_ob` keeps the live `JOB_TYPE` object alive.
        if unsafe { crate::process::exports::PsGetJobSilo(job_ob.as_ptr().cast(), &raw mut silo) }
            != STATUS_JOB_NO_CONTAINER
            || silo != core::ptr::dangling_mut()
        {
            return Err("PsGetJobSilo gave a job in no silo a silo");
        }
        drop(job_ob);

        // Attaching: what comes back is what to put back.
        // SAFETY: attaching to the host silo (`null`).
        let previous = unsafe { crate::process::exports::PsAttachSiloToCurrentThread(host) };
        let attached_to = (
            crate::process::exports::PsGetCurrentSilo(),
            crate::process::exports::PsGetCurrentServerSilo(),
        );
        // SAFETY: nested attach to the host silo (`null`).
        let inner = unsafe { crate::process::exports::PsAttachSiloToCurrentThread(host) };
        // SAFETY: `inner` is the exact token returned by the inner attach.
        unsafe { crate::process::exports::PsDetachSiloFromCurrentThread(inner) };
        // SAFETY: `previous` is the exact token returned by the outer attach.
        unsafe { crate::process::exports::PsDetachSiloFromCurrentThread(previous) };
        // SAFETY: re-attaching to the host silo (`null`).
        let again = unsafe { crate::process::exports::PsAttachSiloToCurrentThread(host) };
        // SAFETY: `again` is the exact token returned by the attach above.
        unsafe { crate::process::exports::PsDetachSiloFromCurrentThread(again) };
        if previous != mark || again != mark || !inner.is_null() {
            return Err("attaching did not return what the thread was attached to before");
        }
        if attached_to != (host, host) || !crate::process::exports::PsGetCurrentSilo().is_null() {
            return Err("a thread attached to the host silo is not in the host silo");
        }
        // Every thread starts attached to nothing.
        PEER_STARTED_WITH.store(host, Ordering::Release);
        let other = thread::create_referenced(peer, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        // SAFETY: `other` is a live referenced thread dispatcher object; wait for its exit.
        unsafe { wait::wait(Some(other.cast()), None) };
        // SAFETY: release the reference returned by `create_referenced`.
        unsafe { object::dereference(other.cast()) };
        if PEER_STARTED_WITH.load(Ordering::Acquire) != mark {
            return Err("a new thread does not start attached to no silo");
        }

        // Contexts.
        let before = counts();
        let (status, untouched) = new_context(host, 0, true);
        if status != STATUS_INVALID_PARAMETER || untouched != core::ptr::dangling_mut() {
            return Err("a context was made from a pool it is not made from");
        }
        for (pool_type, ty) in [
            (
                NON_PAGED_POOL_NX,
                &raw const object::SILO_CONTEXT_NONPAGED_TYPE,
            ),
            (PAGED_POOL, &raw const object::SILO_CONTEXT_PAGED_TYPE),
        ] {
            let cleaned = CLEANED.load(Ordering::Acquire);
            let (status, context) = new_context(host, pool_type, true);
            if status != STATUS_SUCCESS {
                return Err("no memory for a silo context");
            }
            let body = context.cast::<[u8; 64]>();
            // SAFETY: `context` is a freshly created 64-byte silo context owned by this test.
            let zeroed = unsafe { body.read() } == [0; 64];
            // SAFETY: `context` is uniquely held by this test; write test bytes to its 64-byte body.
            unsafe { body.write([0x5A; 64]) };
            // SAFETY: `context` is a live OB-managed silo context object.
            let its_type = core::ptr::eq(unsafe { object::type_of(context.cast()) }, ty);
            // SAFETY: `context` is a live OB-managed object; take a second reference.
            unsafe { crate::object::exports::ObfReferenceObject(context) };
            // SAFETY: release one of the two references held by this test.
            unsafe { crate::process::exports::PsDereferenceSiloContext(context) };
            let kept = CLEANED.load(Ordering::Acquire) == cleaned;
            // SAFETY: release the remaining reference held by this test.
            unsafe { crate::process::exports::PsDereferenceSiloContext(context) };
            if !zeroed || !its_type {
                return Err("a silo context is not a zeroed object of its pool's type");
            }
            if !kept {
                return Err("a silo context was cleaned up while it was referenced");
            }
            if CLEANED.load(Ordering::Acquire) != cleaned + 1
                || LAST_CLEANED.load(Ordering::Acquire) != context
            {
                return Err("a silo context was not cleaned up once, by its routine, with itself");
            }
        }
        // One made without a routine just goes.
        let (status, context) = new_context(host, PAGED_POOL, false);
        if status != STATUS_SUCCESS {
            return Err("no memory for a silo context");
        }
        // SAFETY: the creating reference.
        unsafe { crate::process::exports::PsDereferenceSiloContext(context) };
        if counts() != [before[0], before[1], before[2] + 2] {
            return Err("a callback ran that should not have");
        }

        // Slots.
        let (mut first, mut second) = (u32::MAX, u32::MAX);
        // SAFETY: `first` is a writable local `u32`.
        let st1 = unsafe { crate::process::exports::PsAllocSiloContextSlot(0, &raw mut first) };
        // SAFETY: `second` is a writable local `u32`.
        let st2 = unsafe { crate::process::exports::PsAllocSiloContextSlot(0, &raw mut second) };
        let allocated = [st1, st2];
        if allocated != [STATUS_SUCCESS; 2] || first == second || !Slots::exists(first) {
            return Err("two slots could not be allocated");
        }
        let looked = [permanent(first), permanent(0xFFFF)];
        let freed = [
            crate::process::exports::PsFreeSiloContextSlot(second),
            crate::process::exports::PsFreeSiloContextSlot(first),
            crate::process::exports::PsFreeSiloContextSlot(first),
            crate::process::exports::PsFreeSiloContextSlot(0xFFFF),
        ];
        if looked != [(STATUS_NOT_FOUND, host), (STATUS_INVALID_PARAMETER, host)] {
            return Err("an empty slot, or a slot there is not, was not reported as such");
        }
        let invalid = STATUS_INVALID_PARAMETER;
        if freed != [STATUS_SUCCESS, STATUS_SUCCESS, invalid, invalid] {
            return Err("a slot was not freed exactly once");
        }
        Ok(27)
    }

    fn registration(
        monitor_host: bool,
        name: *const nk_ntabi::io::UNICODE_STRING,
        create: bool,
        terminate: bool,
    ) -> SILO_MONITOR_REGISTRATION {
        SILO_MONITOR_REGISTRATION {
            Version: nk_ntabi::silo::SILO_MONITOR_REGISTRATION_VERSION,
            MonitorHost: u8::from(monitor_host),
            MonitorExistingSilos: 1,
            Reserved: [0; 5],
            ComponentName: name,
            CreateCallback: if create {
                on_create as *mut c_void
            } else {
                core::ptr::null_mut()
            },
            TerminateCallback: if terminate {
                on_terminate as *mut c_void
            } else {
                core::ptr::null_mut()
            },
        }
    }

    fn register(registration: &SILO_MONITOR_REGISTRATION) -> (NTSTATUS, *mut c_void) {
        let mut monitor = core::ptr::dangling_mut::<c_void>();
        // SAFETY: locals that outlive the call.
        let status = unsafe {
            crate::process::exports::PsRegisterSiloMonitor(registration, &raw mut monitor)
        };
        (status, monitor)
    }

    /// A monitor's whole life as a driver lives it: registered, started
    /// (the host silo is announced then and there), a context kept in its
    /// slot, unregistered (the host silo's end is announced and the
    /// context cleaned up). Returns the calls made.
    pub(crate) fn monitor_test() -> Result<u32, &'static str> {
        let host = core::ptr::null_mut::<c_void>();
        let component: [u16; 2] = [0x4E, 0x4B];
        let name = nk_ntabi::io::UNICODE_STRING {
            Length: 4,
            MaximumLength: 4,
            Buffer: component.as_ptr().cast_mut(),
        };
        let empty = nk_ntabi::io::UNICODE_STRING { Length: 0, ..name };
        WRONG.store(0, Ordering::Relaxed);
        CREATE_STATUS.store(0, Ordering::Release);
        STARTER.store(thread::CurrentThread::current().ptr(), Ordering::Release);
        let before = counts();
        let since = || {
            let now = counts();
            [now[0] - before[0], now[1] - before[1], now[2] - before[2]]
        };

        // Registrations that are refused.
        let untouched = core::ptr::dangling_mut::<c_void>();
        let refused = [
            register(&SILO_MONITOR_REGISTRATION {
                Version: 0,
                ..registration(true, &raw const name, true, true)
            }),
            register(&registration(true, &raw const name, false, false)),
            register(&registration(true, core::ptr::null(), true, true)),
            register(&registration(true, &raw const empty, true, true)),
        ];
        if refused != [(STATUS_INVALID_PARAMETER, untouched); 4] {
            return Err("a registration that says too little was accepted");
        }
        // A thread attached to something that is not the host silo.
        // SAFETY: test exercises non-host sentinel before restoring `previous`.
        let previous = unsafe {
            crate::process::exports::PsAttachSiloToCurrentThread(core::ptr::dangling_mut())
        };
        let elsewhere = register(&registration(true, &raw const name, true, true));
        // SAFETY: `previous` is the exact token returned by `PsAttachSiloToCurrentThread` above.
        unsafe { crate::process::exports::PsDetachSiloFromCurrentThread(previous) };
        if elsewhere != (STATUS_PRIVILEGE_NOT_HELD, untouched) {
            return Err("a monitor was registered from outside the host silo");
        }

        // Registered: nothing is called, and the monitor has a slot.
        let (status, monitor) = register(&registration(true, &raw const name, true, true));
        if status != STATUS_SUCCESS || since() != [0, 0, 0] {
            return Err("a monitor could not be registered, or registering called something");
        }
        let verdict = (|| {
            // SAFETY: `monitor` was just returned by `PsRegisterSiloMonitor`.
            let slot = unsafe { crate::process::exports::PsGetSiloMonitorContextSlot(monitor) };
            if !Slots::exists(slot) || permanent(slot) != (STATUS_NOT_FOUND, host) {
                return Err("a monitor's slot is not an empty slot of its own");
            }
            // Started: the host silo is announced, once.
            // SAFETY: `monitor` is registered and this test runs at PASSIVE_LEVEL.
            if unsafe { crate::process::exports::PsStartSiloMonitor(monitor) } != STATUS_SUCCESS
                || since() != [1, 0, 0]
            {
                return Err("starting a monitor of the host did not call its create callback once");
            }
            // SAFETY: `monitor` is registered and already started; re-starting is a no-op.
            if unsafe { crate::process::exports::PsStartSiloMonitor(monitor) } != STATUS_SUCCESS
                || since() != [1, 0, 0]
            {
                return Err("starting a started monitor did something");
            }
            // A context in the monitor's slot, to stay.
            let (made, context) = new_context(host, NON_PAGED_POOL_NX, true);
            let (made_too, second) = new_context(host, NON_PAGED_POOL_NX, true);
            let (for_other, stranger) =
                new_context(core::ptr::dangling_mut(), NON_PAGED_POOL_NX, false);
            if (made, made_too, for_other) != (STATUS_SUCCESS, STATUS_SUCCESS, STATUS_SUCCESS) {
                return Err("no memory for a silo context");
            }
            // SAFETY: `stranger` is a live referenced silo context.
            let ins0 = unsafe {
                crate::process::exports::PsInsertPermanentSiloContext(host, slot, stranger)
            };
            // SAFETY: `context` is a live referenced silo context.
            let ins1 = unsafe {
                crate::process::exports::PsInsertPermanentSiloContext(host, 0xFFFF, context)
            };
            // SAFETY: `context` is a live referenced silo context.
            let ins2 = unsafe {
                crate::process::exports::PsInsertPermanentSiloContext(host, slot, context)
            };
            // SAFETY: `second` is a live referenced silo context.
            let ins3 = unsafe {
                crate::process::exports::PsInsertPermanentSiloContext(host, slot, second)
            };
            let inserted = [ins0, ins1, ins2, ins3];
            // SAFETY: release this test's creating reference on `stranger`.
            unsafe { crate::process::exports::PsDereferenceSiloContext(stranger) };
            // SAFETY: release this test's creating reference on `second`.
            unsafe { crate::process::exports::PsDereferenceSiloContext(second) };
            let second_gone =
                since() == [1, 0, 1] && LAST_CLEANED.load(Ordering::Acquire) == second;
            let found = permanent(slot);
            // The maker lets go: the slot holds the context.
            // SAFETY: release this test's creating reference on `context`.
            unsafe { crate::process::exports::PsDereferenceSiloContext(context) };
            let held = since() == [1, 0, 1] && permanent(slot) == (STATUS_SUCCESS, context);
            let invalid = STATUS_INVALID_PARAMETER;
            if inserted != [invalid, invalid, STATUS_SUCCESS, STATUS_NOT_SUPPORTED] {
                return Err("a context was not put in a slot exactly when it may be");
            }
            if !second_gone {
                return Err("a context that was refused a slot was not cleaned up when let go");
            }
            if found != (STATUS_SUCCESS, context) || !held {
                return Err("a slot does not hold the context put there");
            }
            Ok((slot, context))
        })();
        // Unregistered: the host silo's end is announced, the context in
        // the slot is cleaned up, and the slot is free again.
        // SAFETY: the monitor registered above, not used again.
        unsafe { crate::process::exports::PsUnregisterSiloMonitor(monitor) };
        let (slot, context) = verdict?;
        if since() != [1, 1, 2] || LAST_CLEANED.load(Ordering::Acquire) != context {
            return Err(
                "unregistering did not announce the end once and clean up the slot's context",
            );
        }
        if permanent(slot) != (STATUS_NOT_FOUND, host)
            || crate::process::exports::PsFreeSiloContextSlot(slot) != STATUS_INVALID_PARAMETER
        {
            return Err("an unregistered monitor's slot was not emptied and freed");
        }

        // A monitor that does not watch the host: nothing is ever called.
        // One with only a terminate callback is never started, so that is
        // not called either.
        for quiet in [
            registration(false, &raw const name, true, true),
            registration(true, &raw const name, false, true),
        ] {
            let (status, monitor) = register(&quiet);
            if status != STATUS_SUCCESS {
                return Err("a monitor could not be registered");
            }
            // SAFETY: `monitor` was just registered and this test runs at PASSIVE_LEVEL.
            let started = unsafe { crate::process::exports::PsStartSiloMonitor(monitor) };
            // SAFETY: `monitor` was registered above and is not used again.
            unsafe { crate::process::exports::PsUnregisterSiloMonitor(monitor) };
            if started != STATUS_SUCCESS || since() != [1, 1, 2] {
                return Err("a monitor with nothing to be told of was told something");
            }
        }

        // A create callback that fails: its status comes back, the
        // terminate callback undoes it, and the monitor is not started.
        let (status, monitor) = register(&registration(true, &raw const name, true, true));
        if status != STATUS_SUCCESS {
            return Err("a monitor could not be registered");
        }
        CREATE_STATUS.store(STATUS_UNSUCCESSFUL.cast_unsigned(), Ordering::Release);
        // SAFETY: `monitor` was just registered and this test runs at PASSIVE_LEVEL.
        let failed_st = unsafe { crate::process::exports::PsStartSiloMonitor(monitor) };
        let after_start = since();
        // SAFETY: `monitor` was registered above and is not used again.
        unsafe { crate::process::exports::PsUnregisterSiloMonitor(monitor) };
        let failed = (failed_st, after_start);
        CREATE_STATUS.store(0, Ordering::Release);
        STARTER.store(core::ptr::null_mut(), Ordering::Release);
        if failed != (STATUS_UNSUCCESSFUL, [2, 2, 2]) || since() != [2, 2, 2] {
            return Err("a failing create callback did not fail the start and get undone once");
        }
        if WRONG.load(Ordering::Relaxed) != 0 {
            return Err(
                "a callback was not called for the host silo, on the caller's thread, at PASSIVE_LEVEL with APCs off",
            );
        }
        Ok(34)
    }

    /// Monitors, slots and contexts from threads on every processor at
    /// once: every start is announced once and every context cleaned up
    /// once, and nothing is left. Returns the monitors that lived.
    pub(crate) fn smp_test() -> Result<u32, &'static str> {
        const ROUNDS: u32 = 200;
        static FAILED: AtomicU32 = AtomicU32::new(0);
        fn body(_: usize) {
            let host = core::ptr::null_mut::<c_void>();
            let component: [u16; 2] = [0x4E, 0x4B];
            let name = nk_ntabi::io::UNICODE_STRING {
                Length: 4,
                MaximumLength: 4,
                Buffer: component.as_ptr().cast_mut(),
            };
            for _ in 0..ROUNDS {
                let (status, monitor) = register(&registration(true, &raw const name, true, true));
                let (made, context) = new_context(host, NON_PAGED_POOL_NX, true);
                if status != STATUS_SUCCESS || made != STATUS_SUCCESS {
                    FAILED.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                // SAFETY: `monitor` was just registered by this thread.
                let slot = unsafe { crate::process::exports::PsGetSiloMonitorContextSlot(monitor) };
                // SAFETY: attaching this thread to the host silo (`null`).
                let previous =
                    unsafe { crate::process::exports::PsAttachSiloToCurrentThread(host) };
                // SAFETY: `monitor` was registered by this thread at PASSIVE_LEVEL.
                let ok = unsafe { crate::process::exports::PsStartSiloMonitor(monitor) } == STATUS_SUCCESS
                    // SAFETY: `context` is a live referenced silo context.
                    && unsafe { crate::process::exports::PsInsertPermanentSiloContext(host, slot, context) }
                        == STATUS_SUCCESS
                    && permanent(slot) == (STATUS_SUCCESS, context)
                    && crate::process::exports::PsGetCurrentSilo().is_null();
                // SAFETY: `previous` is the exact token returned by `PsAttachSiloToCurrentThread` above.
                unsafe { crate::process::exports::PsDetachSiloFromCurrentThread(previous) };
                // SAFETY: release this thread's creating reference on `context`.
                unsafe { crate::process::exports::PsDereferenceSiloContext(context) };
                // SAFETY: `monitor` was registered by this thread and is not used again.
                unsafe { crate::process::exports::PsUnregisterSiloMonitor(monitor) };
                if !ok || previous.addr() != THREAD_NOT_ATTACHED {
                    FAILED.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let before = counts();
        let threads_before = thread::count();
        FAILED.store(0, Ordering::Relaxed);
        WRONG.store(0, Ordering::Relaxed);
        STARTER.store(core::ptr::null_mut(), Ordering::Release);
        CREATE_STATUS.store(0, Ordering::Release);
        let processors = crate::kcore::smp::online_count();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "online CPU count is at most 64"
        )]
        let threads = processors.max(2) as u32;
        for n in 0..threads as usize {
            thread::create_on_cpu(body, 0, thread::NORMAL_PRIORITY, n % processors)?;
        }
        thread::settle(threads_before);
        let lived = threads * ROUNDS;
        if FAILED.load(Ordering::Relaxed) != 0 || WRONG.load(Ordering::Relaxed) != 0 {
            return Err("a monitor's life went wrong on some processor");
        }
        let now = counts();
        if [now[0] - before[0], now[1] - before[1], now[2] - before[2]] != [lived; 3] {
            return Err("starts, ends and cleanups do not number the monitors that lived");
        }
        Ok(lived)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
