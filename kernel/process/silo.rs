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

use crate::executive::pushlock::{PassiveRank, RankedMutex};
use crate::kcore::seh::{self, Guard};
use crate::kcore::{Rank, SpinLock, thread};
use crate::memory::pool;
use crate::object::object;
use core::ffi::c_void;
use nk_ntabi::silo::{SILO_MONITOR_REGISTRATION, THREAD_NOT_ATTACHED};
use nk_ntabi::status::*;
use nk_ntabi::thread as thread_layout;
use nk_process::silo::{SLOTS, Slots};

/// Pool tag of silo monitors, Windows' own for them.
const MONITOR_TAG: u32 = u32::from_le_bytes(*b"SilM");

/// `PagedPool` and `NonPagedPoolNx`: the pools a context may ask for.
const PAGED_POOL: u32 = 1;
const NON_PAGED_POOL_NX: u32 = 0x200;

/// Stop: `silo` is not null, and there is no silo but the host.
fn no_such_silo(routine: &str, silo: usize) -> ! {
    crate::debug::bugcheck(format_args!(
        "{routine}: {silo:#x} is not a silo: there is none but the host silo, which is null"
    ))
}

/// The calling thread's `ETHREAD.Silo` (only in thread context).
fn attached_for(cur: &thread::CurrentThread) -> *mut *mut c_void {
    thread::object_field!(cur.ptr(), thread_layout::SILO)
}

/// The calling thread's `ETHREAD.Silo`.
fn attached() -> *mut *mut c_void {
    attached_for(&thread::CurrentThread::current())
}

/// [`PsAttachSiloToCurrentThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psattachsilotocurrentthread):
/// attach the calling thread to `silo` and return what it was attached
/// to, for [`PsDetachSiloFromCurrentThread`] to put back. A thread
/// attached to nothing, which is how a thread starts, returns Windows'
/// mark for that (-3), not a silo.
///
/// # Safety
/// `silo` is null (host silo) or a valid silo pointer per the WDK contract.
pub(crate) unsafe extern "C" fn PsAttachSiloToCurrentThread(silo: *mut c_void) -> *mut c_void {
    // SAFETY: a pointer-aligned field of the running thread's block,
    // which only the thread itself reads and writes.
    unsafe { attached().replace(silo) }
}

/// [`PsDetachSiloFromCurrentThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psdetachsilofromcurrentthread):
/// put back what [`PsAttachSiloToCurrentThread`] returned.
///
/// # Safety
/// `previous` is the exact token returned by the matching
/// [`PsAttachSiloToCurrentThread`] call on this thread.
pub(crate) unsafe extern "C" fn PsDetachSiloFromCurrentThread(previous: *mut c_void) {
    // SAFETY: as in `PsAttachSiloToCurrentThread`.
    unsafe { attached().write(previous) };
}

/// The calling thread's owning process's `EPROCESS.ServerSilo` (always null on
/// NK). Anything else there is not NK's doing.
fn process_server_silo(cur: &thread::CurrentThread, routine: &str) -> *mut c_void {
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

/// `PsGetCurrentSilo`: return the current thread's active silo (null for host).
#[deprecated(note = "NT export shim; interior code must call `process::silo::current_silo`")]
pub(crate) extern "C" fn PsGetCurrentSilo() -> *mut c_void {
    current_silo()
}

/// [`PsGetCurrentServerSilo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentserversilo):
/// the server silo the calling thread is in, or null in none: the
/// process's (`EPROCESS.ServerSilo`) for a thread attached to nothing,
/// none for a thread attached to the host silo. Windows also answers
/// null from an interrupt or a DPC routine, where the thread is
/// anybody's; that is the answer here in any case.
pub(crate) extern "C" fn PsGetCurrentServerSilo() -> *mut c_void {
    let Some(cur) = thread::CurrentThread::get() else {
        return core::ptr::null_mut();
    };
    // SAFETY: `cur` is the running thread; its `Silo` slot is thread-local.
    let silo = unsafe { attached_for(&cur).read() };
    if silo.addr() == THREAD_NOT_ATTACHED {
        return process_server_silo(&cur, "PsGetCurrentServerSilo");
    }
    if !silo.is_null() {
        no_such_silo("PsGetCurrentServerSilo", silo.addr());
    }
    silo
}

/// [`PsIsHostSilo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psishostsilo):
/// the host silo is the null one.
pub(crate) extern "C" fn PsIsHostSilo(silo: *mut c_void) -> u8 {
    u8::from(silo.is_null())
}

/// `PsGetSiloIdentifier`: numeric identifier of `silo` (0 for the host silo).
pub(crate) extern "C" fn PsGetSiloIdentifier(silo: *mut c_void) -> u32 {
    if !silo.is_null() {
        no_such_silo("PsGetSiloIdentifier", silo.addr());
    }
    0
}

/// `PsGetEffectiveServerSilo`: return the server silo governing `silo`
/// (`rdbss.sys`). NK has only the host silo (`null`).
pub(crate) extern "C" fn PsGetEffectiveServerSilo(silo: *mut c_void) -> *mut c_void {
    if !silo.is_null() {
        no_such_silo("PsGetEffectiveServerSilo", silo.addr());
    }
    core::ptr::null_mut()
}

/// `PsGetThreadServerSilo`: return the server silo of `_thread` (`hvsocket.sys`).
/// `_thread` is unused because NK has only the host silo (`null`).
pub(crate) extern "C" fn PsGetThreadServerSilo(
    _thread: *mut crate::kcore::thread::Thread,
) -> *mut c_void {
    core::ptr::null_mut()
}

/// Zero container GUID for the host silo (`PsGetSiloContainerId`).
static HOST_CONTAINER_ID: [u8; 16] = [0; 16];

/// `PsGetSiloContainerId`: return the container GUID of `silo` (`hvsocket.sys`;
/// the host silo's container GUID is all zeros).
pub(crate) extern "C" fn PsGetSiloContainerId(silo: *mut c_void) -> *const [u8; 16] {
    if !silo.is_null() {
        no_such_silo("PsGetSiloContainerId", silo.addr());
    }
    &raw const HOST_CONTAINER_ID
}

/// [`PsGetJobSilo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetjobsilo):
/// return the silo a job is, or belongs to. `STATUS_INVALID_PARAMETER` for a
/// null job (nothing written), `STATUS_OBJECT_TYPE_MISMATCH` for a non-job
/// object. NK implements regular job objects without container silos, so every
/// live job belongs to the host silo (`null`).
///
/// It is also the export
/// [`PsGetJobServerSilo`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetjobserversilo),
/// which has the same parameters and statuses: with no silos, a job's
/// server silo is the host's too.
///
/// # Safety
/// `job` is null or a live OB-managed object; `silo` is null or writable.
pub(crate) unsafe extern "C" fn PsGetJobSilo(job: *mut c_void, silo: *mut *mut c_void) -> NTSTATUS {
    if job.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract, `job` is a live OB-managed object.
    let ty = unsafe { object::type_of(job.cast()) };
    if !core::ptr::eq(ty, &raw const object::JOB_TYPE) {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    if !silo.is_null() {
        // SAFETY: per the contract; regular jobs live in the host silo (null).
        unsafe { silo.write_unaligned(core::ptr::null_mut()) };
    }
    STATUS_SUCCESS
}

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

fn get_property(obj: usize, key_id: usize) -> *mut c_void {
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
unsafe fn set_property(object: *mut c_void, key: *const c_void, value: *mut c_void) -> NTSTATUS {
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

/// `PsGetJobProperty`: retrieve a property previously attached to `job` under
/// `key`, or null if absent.
pub(crate) extern "C" fn PsGetJobProperty(job: *mut c_void, key: *const c_void) -> *mut c_void {
    get_property(job.addr(), key.addr())
}

/// `PsSetJobProperty`: attach or remove (`value == null`) a property on `job`.
///
/// # Safety
/// `value` is null or a live OB-managed object that the caller holds a reference to.
pub(crate) unsafe extern "C" fn PsSetJobProperty(
    job: *mut c_void,
    key: *const c_void,
    value: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { set_property(job, key, value) }
}

/// `PsGetThreadProperty`: retrieve a property previously attached to `thread`
/// under `key`, or null if absent.
pub(crate) extern "C" fn PsGetThreadProperty(
    thread: *mut crate::kcore::thread::Thread,
    key: *const c_void,
    flags: u32,
) -> *mut c_void {
    if flags & !1 != 0 {
        return core::ptr::null_mut();
    }
    get_property(thread.addr(), key.addr())
}

/// `PsSetThreadProperty`: attach or remove (`value == null`) a property on
/// `thread`.
///
/// # Safety
/// `value` is null or a live OB-managed object that the caller holds a reference to.
pub(crate) unsafe extern "C" fn PsSetThreadProperty(
    thread: *mut crate::kcore::thread::Thread,
    key: *const c_void,
    value: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { set_property(thread.cast(), key, value) }
}

// ---- contexts and slots -------------------------------------------------

/// What NK keeps about a silo context, in front of the object
/// (`ob::object::own_record`): the silo it was made for and the
/// driver's routine to call when it goes.
#[repr(C)]
struct ContextRecord {
    silo: *mut c_void,
    cleanup: usize,
}

/// How much room that takes.
pub(crate) const CONTEXT_RECORD: usize = size_of::<ContextRecord>();

/// Whether `body` is a silo context.
///
/// # Safety
/// `body` is an object-manager object.
unsafe fn is_context(body: *mut u8) -> bool {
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

/// [`PsCreateSiloContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pscreatesilocontext):
/// a context of `size` bytes for `silo`, an object with one reference,
/// the caller's ([`PsDereferenceSiloContext`]). `cleanup`, if any, is
/// called with the context when the last reference goes. The pool is
/// `PagedPool` or `NonPagedPoolNx` and decides the object's type, as
/// on Windows; any other is `STATUS_INVALID_PARAMETER`. NK's pool does
/// not page either kind out.
///
/// # Safety
/// `context` points to room for a pointer; `cleanup` is null or a
/// routine that may be called with the context.
pub(crate) unsafe extern "C" fn PsCreateSiloContext(
    silo: *mut c_void,
    size: u32,
    pool_type: u32,
    cleanup: *mut c_void,
    context: *mut *mut c_void,
) -> NTSTATUS {
    let ty = match pool_type {
        PAGED_POOL => &object::SILO_CONTEXT_PAGED_TYPE,
        NON_PAGED_POOL_NX => &object::SILO_CONTEXT_NONPAGED_TYPE,
        _ => return STATUS_INVALID_PARAMETER,
    };
    let Some(body) = object::create(ty, size as usize) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `body` is a fresh silo context object with `CONTEXT_RECORD` front space.
    let rec_ptr = unsafe { object::own_record(body) }.cast::<ContextRecord>();
    // SAFETY: `rec_ptr` points to the exclusive, uninitialized `ContextRecord` of `body`.
    unsafe {
        rec_ptr.write(ContextRecord {
            silo,
            cleanup: cleanup.addr(),
        });
    }
    // SAFETY: caller guarantees `context` points to writable room for a pointer.
    unsafe { context.write_unaligned(body.cast()) };
    STATUS_SUCCESS
}

/// [`PsDereferenceSiloContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psdereferencesilocontext):
/// give up a reference to a context.
///
/// # Safety
/// `context` is a silo context the caller holds a reference to.
pub(crate) unsafe extern "C" fn PsDereferenceSiloContext(context: *mut c_void) {
    // SAFETY: per the contract, adopts and drops the caller's silo context reference.
    drop(unsafe { object::ObRef::adopt(context.cast()) });
}

/// [`PsReferenceSiloContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psreferencesilocontext):
/// take another reference to a context.
///
/// # Safety
/// `context` is a silo context the caller holds a reference to.
pub(crate) unsafe extern "C" fn PsReferenceSiloContext(context: *mut c_void) {
    // SAFETY: per the contract, takes a new counted reference for the caller.
    let _ = unsafe { object::ObRef::new(context.cast()) }.into_raw();
}

/// The slots, and what the host silo keeps in each: a context it holds
/// a reference to, or `None`.
struct Host {
    slots: Slots,
    contexts: [Option<object::ObRef>; SLOTS],
}

static HOST: SpinLock<Host> = SpinLock::new(
    Rank::Silo,
    Host {
        slots: Slots::new(),
        contexts: [const { None }; SLOTS],
    },
);

/// [`PsAllocSiloContextSlot`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psallocsilocontextslot):
/// a slot number, the lowest free one. Without one left,
/// `STATUS_INSUFFICIENT_RESOURCES`, and nothing is written.
///
/// # Safety
/// `slot` points to room for a 32-bit number.
pub(crate) unsafe extern "C" fn PsAllocSiloContextSlot(
    _reserved: usize,
    slot: *mut u32,
) -> NTSTATUS {
    let allocated = HOST.lock().slots.allocate();
    match allocated {
        Some(number) => {
            // SAFETY: per the contract.
            unsafe { slot.write_unaligned(number) };
            STATUS_SUCCESS
        }
        None => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// [`PsFreeSiloContextSlot`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psfreesilocontextslot):
/// give a slot number back. `STATUS_INVALID_PARAMETER` for a number
/// that is not an allocated slot. What the host silo holds in the slot
/// stays there, as on Windows, where only silos that are jobs are
/// looked at: a driver empties its slots first.
pub(crate) extern "C" fn PsFreeSiloContextSlot(slot: u32) -> NTSTATUS {
    if HOST.lock().slots.free(slot) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// [`PsInsertPermanentSiloContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psinsertpermanentsilocontext):
/// put a context in a slot of the host silo, to stay. The storage
/// takes a reference of its own.
///
/// | Refusal | Status |
/// | --- | --- |
/// | the context was made for another silo | `STATUS_INVALID_PARAMETER` |
/// | no such slot number | `STATUS_INVALID_PARAMETER` |
/// | the slot holds a context already | `STATUS_NOT_SUPPORTED` |
///
/// A slot number that was never allocated stops the system, as
/// Windows' fast fail does (`0x139`).
///
/// # Safety
/// `context` is an object the caller holds a reference to.
pub(crate) unsafe extern "C" fn PsInsertPermanentSiloContext(
    silo: *mut c_void,
    slot: u32,
    context: *mut c_void,
) -> NTSTATUS {
    if !silo.is_null() {
        no_such_silo("PsInsertPermanentSiloContext", silo.addr());
    }
    let body = context.cast::<u8>();
    // SAFETY: caller guarantees `context` is a live OB-managed object.
    if unsafe { is_context(body) } {
        // SAFETY: `body` is a silo context with a `ContextRecord` prefix.
        let rec_ptr = unsafe { object::own_record(body) }.cast::<ContextRecord>();
        // SAFETY: `PsCreateSiloContext` initialized this `ContextRecord`.
        let rec_silo = unsafe { (*rec_ptr).silo };
        if !rec_silo.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
    }
    if !Slots::exists(slot) {
        return STATUS_INVALID_PARAMETER;
    }
    // The storage's reference, taken before the context can be found
    // there and dropped outside `HOST` if the slot is already occupied.
    // SAFETY: per the contract.
    let owned = unsafe { object::ObRef::new(body) };
    let rejected = {
        let mut host = HOST.lock();
        if !host.slots.allocated(slot) {
            crate::debug::bugcheck(format_args!(
                "0x00000139 KERNEL_SECURITY_CHECK_FAILURE: a silo context for slot {slot}, \
                 which is not allocated (parameters 0x5, 0, 0, 0)"
            ));
        }
        let held = &mut host.contexts[slot as usize];
        if held.is_none() {
            *held = Some(owned);
            None
        } else {
            Some(owned)
        }
    };
    if let Some(unused) = rejected {
        drop(unused);
        STATUS_NOT_SUPPORTED
    } else {
        STATUS_SUCCESS
    }
}

/// [`PsGetPermanentSiloContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetpermanentsilocontext):
/// the context in a slot of the host silo. No reference is taken: the
/// context is there to stay. The caller's pointer is set to null
/// first, whatever follows: `STATUS_INVALID_PARAMETER` for no such
/// slot number, `STATUS_NOT_FOUND` for an empty slot.
///
/// # Safety
/// `context` points to room for a pointer.
pub(crate) unsafe extern "C" fn PsGetPermanentSiloContext(
    silo: *mut c_void,
    slot: u32,
    context: *mut *mut c_void,
) -> NTSTATUS {
    if !silo.is_null() {
        no_such_silo("PsGetPermanentSiloContext", silo.addr());
    }
    // SAFETY: per the contract.
    unsafe { context.write_unaligned(core::ptr::null_mut()) };
    if !Slots::exists(slot) {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(held) = HOST.lock().contexts[slot as usize]
        .as_ref()
        .map(object::ObRef::cast::<c_void>)
    else {
        return STATUS_NOT_FOUND;
    };
    // SAFETY: per the contract.
    unsafe { context.write_unaligned(held) };
    STATUS_SUCCESS
}

// ---- monitors -----------------------------------------------------------

/// A silo monitor: what `PsRegisterSiloMonitor` hands back, opaque to
/// the driver.
struct Monitor {
    /// Its create callback has run for the silos there are.
    started: bool,
    /// It watches the host silo.
    monitor_host: bool,
    /// The slot allocated for it.
    slot: u32,
    create: usize,
    terminate: usize,
}

/// The mutex that serialises starting and unregistering monitors.
static MONITORS: RankedMutex = RankedMutex::new_uninit(PassiveRank::SiloMonitors);

/// Make the monitors' mutex. Once, before the first driver.
pub(crate) fn init() {
    MONITORS.init();
}

/// Call a monitor's callback for the host silo while the caller holds
/// `MONITORS` covered by `seh::drop_on_unwind`.
///
/// # Safety
/// `routine` is the driver's callback; `MONITORS` is held and SEH-covered.
unsafe fn call_monitor(routine: usize) -> NTSTATUS {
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

/// [`PsRegisterSiloMonitor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psregistersilomonitor):
/// make a monitor from a registration and give it a slot of its own.
/// Nothing is called until the monitor is started.
///
/// | Refusal | Status |
/// | --- | --- |
/// | version 0; no component name, or an empty one; neither callback | `STATUS_INVALID_PARAMETER` |
/// | the calling thread is not in the host silo | `STATUS_PRIVILEGE_NOT_HELD` |
/// | no memory, or no slot left | `STATUS_INSUFFICIENT_RESOURCES` |
///
/// # Safety
/// `registration` points to a `SILO_MONITOR_REGISTRATION`; `monitor`
/// points to room for a pointer.
pub(crate) unsafe extern "C" fn PsRegisterSiloMonitor(
    registration: *const SILO_MONITOR_REGISTRATION,
    monitor: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `registration` points to a readable `SILO_MONITOR_REGISTRATION`.
    let reg = unsafe { registration.read_unaligned() };
    let version = reg.Version;
    let monitor_host = reg.MonitorHost != 0;
    let name = reg.ComponentName;
    let create = reg.CreateCallback.addr();
    let terminate = reg.TerminateCallback.addr();
    let named = if !name.is_null() {
        let len_slot = name
            .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::io::UNICODE_STRING, Length))
            .cast::<u16>();
        // SAFETY: non-null `ComponentName` points to a readable `UNICODE_STRING`.
        unsafe { len_slot.read_unaligned() != 0 }
    } else {
        false
    };
    if version == 0 || !named || (create == 0 && terminate == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if !current_silo().is_null() {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    let Some(slot) = HOST.lock().slots.allocate() else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Ok(new) = pool::PoolBox::try_new(
        MONITOR_TAG,
        Monitor {
            started: false,
            monitor_host,
            slot,
            create,
            terminate,
        },
    ) else {
        let _ = HOST.lock().slots.free(slot);
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: caller guarantees `monitor` points to writable room for a pointer.
    unsafe { monitor.write_unaligned(new.into_raw().cast()) };
    STATUS_SUCCESS
}

/// [`PsGetSiloMonitorContextSlot`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetsilomonitorcontextslot):
/// the slot a monitor was given.
///
/// # Safety
/// `monitor` came from [`PsRegisterSiloMonitor`].
pub(crate) unsafe extern "C" fn PsGetSiloMonitorContextSlot(monitor: *mut c_void) -> u32 {
    let slot_ptr = monitor
        .cast::<Monitor>()
        .wrapping_byte_add(core::mem::offset_of!(Monitor, slot))
        .cast::<u32>();
    // SAFETY: caller guarantees `monitor` came from `PsRegisterSiloMonitor`; `slot` is immutable.
    unsafe { slot_ptr.read() }
}

/// [`PsStartSiloMonitor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psstartsilomonitor):
/// tell a monitor of the silos there are. A monitor that watches the
/// host has its create callback called for the host silo, then and
/// there, on the calling thread; no other silo exists to tell it of.
///
/// As Windows 10 does it: a monitor already started, or one without a
/// create callback, is left as it is, with success; and if the create
/// callback fails, the terminate callback, if there is one, is called
/// to undo it, the monitor is not started, and the callback's status
/// is returned.
///
/// # Safety
/// `monitor` came from [`PsRegisterSiloMonitor`]; the caller is at
/// `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn PsStartSiloMonitor(monitor: *mut c_void) -> NTSTATUS {
    let monitor = monitor.cast::<Monitor>();
    seh::drop_on_unwind(MONITORS.lock(), |_guard| {
        // SAFETY: `monitor` came from `PsRegisterSiloMonitor` and is serialized by `MONITORS`.
        let Monitor {
            started,
            monitor_host,
            create,
            terminate,
            ..
        } = unsafe { monitor.read() };
        if started || create == 0 {
            STATUS_SUCCESS
        } else {
            let created = if monitor_host {
                // SAFETY: `create` is the driver's callback; `MONITORS` is held under `drop_on_unwind`.
                unsafe { call_monitor(create) }
            } else {
                STATUS_SUCCESS
            };
            if created >= 0 {
                // SAFETY: `MONITORS` serializes writes to `monitor.started`; nothing borrows `monitor`.
                unsafe { (*monitor).started = true };
                STATUS_SUCCESS
            } else {
                if terminate != 0 {
                    // SAFETY: `terminate` is the driver's undo callback; `MONITORS` is held under `drop_on_unwind`.
                    unsafe { call_monitor(terminate) };
                }
                created
            }
        }
    })
}

/// [`PsUnregisterSiloMonitor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psunregistersilomonitor):
/// end a monitor. One that was started and watches the host has its
/// terminate callback called for the host silo. Then, the lock let go,
/// the host silo gives up what it holds in the monitor's slot, the
/// slot is freed, and the monitor is gone.
///
/// # Safety
/// `monitor` came from [`PsRegisterSiloMonitor`] and is not used
/// again; the caller is at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn PsUnregisterSiloMonitor(monitor: *mut c_void) {
    let monitor = monitor.cast::<Monitor>();
    let (monitor_host, slot) = seh::drop_on_unwind(MONITORS.lock(), |_guard| {
        // SAFETY: `monitor` came from `PsRegisterSiloMonitor` and is serialized by `MONITORS`.
        let Monitor {
            started,
            monitor_host,
            slot,
            terminate,
            ..
        } = unsafe { monitor.read() };
        if started {
            // SAFETY: `MONITORS` serializes writes to `monitor.started`; nothing borrows `monitor`.
            unsafe { (*monitor).started = false };
            if terminate != 0 && monitor_host {
                // SAFETY: `terminate` is the driver's callback; `MONITORS` is held under `drop_on_unwind`.
                unsafe { call_monitor(terminate) };
            }
        }
        (monitor_host, slot)
    });
    if monitor_host {
        let held = HOST.lock().contexts[slot as usize].take();
        // Drop the storage's reference outside `HOST` because the context's
        // cleanup routine may run.
        drop(held);
    }
    let was_allocated = HOST.lock().slots.free(slot);
    debug_assert!(was_allocated);
    // SAFETY: pool block is uniquely owned and no longer referenced.
    drop(unsafe { pool::PoolBox::<Monitor>::from_raw(monitor.cast()) });
}

/// [`IoGetSiloParameters`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetsiloparameters):
/// return the `IO_DRIVER_CREATE_CONTEXT` silo parameters attached to
/// `file_object` (`mup.sys`). In NK's host silo, no server-silo override is
/// attached, so this returns null.
pub(crate) extern "C" fn IoGetSiloParameters(
    _file_object: *mut nk_ntabi::io::FILE_OBJECT,
) -> *mut core::ffi::c_void {
    core::ptr::null_mut()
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
            || PsGetCurrentSilo() != silo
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
        let status = unsafe { PsCreateSiloContext(silo, 64, pool_type, routine, &raw mut context) };
        (status, context)
    }

    fn permanent(slot: u32) -> (NTSTATUS, *mut c_void) {
        let mut found = core::ptr::dangling_mut::<c_void>();
        // SAFETY: the result is a local.
        let status =
            unsafe { PsGetPermanentSiloContext(core::ptr::null_mut(), slot, &raw mut found) };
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
            let previous = unsafe { PsAttachSiloToCurrentThread(core::ptr::null_mut()) };
            PEER_STARTED_WITH.store(previous, Ordering::Release);
            // SAFETY: `previous` is the exact token returned by `PsAttachSiloToCurrentThread` above.
            unsafe { PsDetachSiloFromCurrentThread(previous) };
        }
        let host = core::ptr::null_mut::<c_void>();
        let mark = core::ptr::without_provenance_mut::<c_void>(THREAD_NOT_ATTACHED);
        if !PsGetCurrentSilo().is_null() || !PsGetCurrentServerSilo().is_null() {
            return Err("a system thread is not in the host silo, in no server silo");
        }
        if PsIsHostSilo(host) != 1 || PsIsHostSilo(core::ptr::dangling_mut()) != 0 {
            return Err("the host silo is not the null one");
        }
        let mut silo = core::ptr::dangling_mut::<c_void>();
        // SAFETY: null job is rejected without writing `silo`.
        if unsafe { PsGetJobSilo(host, &raw mut silo) } != STATUS_INVALID_PARAMETER
            || silo != core::ptr::dangling_mut()
        {
            return Err("no job was taken for a job, or the caller's pointer was written");
        }
        // Non-job object must fail with STATUS_OBJECT_TYPE_MISMATCH, not bugcheck.
        // SAFETY: System process is a live OB-managed object (not a job).
        if unsafe { PsGetJobSilo(crate::process::process::system().cast(), &raw mut silo) }
            != STATUS_OBJECT_TYPE_MISMATCH
            || silo != core::ptr::dangling_mut()
        {
            return Err("PsGetJobSilo did not reject a non-job object cleanly");
        }
        // Live job object must succeed and report the host silo (null).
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
        if unsafe { PsGetJobSilo(job_ob.as_ptr().cast(), &raw mut silo) } != STATUS_SUCCESS
            || !silo.is_null()
        {
            return Err("PsGetJobSilo did not return host silo (null) for a live job");
        }
        drop(job_ob);

        // Attaching: what comes back is what to put back.
        // SAFETY: attaching to the host silo (`null`).
        let previous = unsafe { PsAttachSiloToCurrentThread(host) };
        let attached_to = (PsGetCurrentSilo(), PsGetCurrentServerSilo());
        // SAFETY: nested attach to the host silo (`null`).
        let inner = unsafe { PsAttachSiloToCurrentThread(host) };
        // SAFETY: `inner` is the exact token returned by the inner attach.
        unsafe { PsDetachSiloFromCurrentThread(inner) };
        // SAFETY: `previous` is the exact token returned by the outer attach.
        unsafe { PsDetachSiloFromCurrentThread(previous) };
        // SAFETY: re-attaching to the host silo (`null`).
        let again = unsafe { PsAttachSiloToCurrentThread(host) };
        // SAFETY: `again` is the exact token returned by the attach above.
        unsafe { PsDetachSiloFromCurrentThread(again) };
        if previous != mark || again != mark || !inner.is_null() {
            return Err("attaching did not return what the thread was attached to before");
        }
        if attached_to != (host, host) || !PsGetCurrentSilo().is_null() {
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
            unsafe { object::ObfReferenceObject(context) };
            // SAFETY: release one of the two references held by this test.
            unsafe { PsDereferenceSiloContext(context) };
            let kept = CLEANED.load(Ordering::Acquire) == cleaned;
            // SAFETY: release the remaining reference held by this test.
            unsafe { PsDereferenceSiloContext(context) };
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
        unsafe { PsDereferenceSiloContext(context) };
        if counts() != [before[0], before[1], before[2] + 2] {
            return Err("a callback ran that should not have");
        }

        // Slots.
        let (mut first, mut second) = (u32::MAX, u32::MAX);
        // SAFETY: `first` is a writable local `u32`.
        let st1 = unsafe { PsAllocSiloContextSlot(0, &raw mut first) };
        // SAFETY: `second` is a writable local `u32`.
        let st2 = unsafe { PsAllocSiloContextSlot(0, &raw mut second) };
        let allocated = [st1, st2];
        if allocated != [STATUS_SUCCESS; 2] || first == second || !Slots::exists(first) {
            return Err("two slots could not be allocated");
        }
        let looked = [permanent(first), permanent(0xFFFF)];
        let freed = [
            PsFreeSiloContextSlot(second),
            PsFreeSiloContextSlot(first),
            PsFreeSiloContextSlot(first),
            PsFreeSiloContextSlot(0xFFFF),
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
        let status = unsafe { PsRegisterSiloMonitor(registration, &raw mut monitor) };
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
        let previous = unsafe { PsAttachSiloToCurrentThread(core::ptr::dangling_mut()) };
        let elsewhere = register(&registration(true, &raw const name, true, true));
        // SAFETY: `previous` is the exact token returned by `PsAttachSiloToCurrentThread` above.
        unsafe { PsDetachSiloFromCurrentThread(previous) };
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
            let slot = unsafe { PsGetSiloMonitorContextSlot(monitor) };
            if !Slots::exists(slot) || permanent(slot) != (STATUS_NOT_FOUND, host) {
                return Err("a monitor's slot is not an empty slot of its own");
            }
            // Started: the host silo is announced, once.
            // SAFETY: `monitor` is registered and this test runs at PASSIVE_LEVEL.
            if unsafe { PsStartSiloMonitor(monitor) } != STATUS_SUCCESS || since() != [1, 0, 0] {
                return Err("starting a monitor of the host did not call its create callback once");
            }
            // SAFETY: `monitor` is registered and already started; re-starting is a no-op.
            if unsafe { PsStartSiloMonitor(monitor) } != STATUS_SUCCESS || since() != [1, 0, 0] {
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
            let ins0 = unsafe { PsInsertPermanentSiloContext(host, slot, stranger) };
            // SAFETY: `context` is a live referenced silo context.
            let ins1 = unsafe { PsInsertPermanentSiloContext(host, 0xFFFF, context) };
            // SAFETY: `context` is a live referenced silo context.
            let ins2 = unsafe { PsInsertPermanentSiloContext(host, slot, context) };
            // SAFETY: `second` is a live referenced silo context.
            let ins3 = unsafe { PsInsertPermanentSiloContext(host, slot, second) };
            let inserted = [ins0, ins1, ins2, ins3];
            // SAFETY: release this test's creating reference on `stranger`.
            unsafe { PsDereferenceSiloContext(stranger) };
            // SAFETY: release this test's creating reference on `second`.
            unsafe { PsDereferenceSiloContext(second) };
            let second_gone =
                since() == [1, 0, 1] && LAST_CLEANED.load(Ordering::Acquire) == second;
            let found = permanent(slot);
            // The maker lets go: the slot holds the context.
            // SAFETY: release this test's creating reference on `context`.
            unsafe { PsDereferenceSiloContext(context) };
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
        unsafe { PsUnregisterSiloMonitor(monitor) };
        let (slot, context) = verdict?;
        if since() != [1, 1, 2] || LAST_CLEANED.load(Ordering::Acquire) != context {
            return Err(
                "unregistering did not announce the end once and clean up the slot's context",
            );
        }
        if permanent(slot) != (STATUS_NOT_FOUND, host)
            || PsFreeSiloContextSlot(slot) != STATUS_INVALID_PARAMETER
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
            let started = unsafe { PsStartSiloMonitor(monitor) };
            // SAFETY: `monitor` was registered above and is not used again.
            unsafe { PsUnregisterSiloMonitor(monitor) };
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
        let failed_st = unsafe { PsStartSiloMonitor(monitor) };
        let after_start = since();
        // SAFETY: `monitor` was registered above and is not used again.
        unsafe { PsUnregisterSiloMonitor(monitor) };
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
                let slot = unsafe { PsGetSiloMonitorContextSlot(monitor) };
                // SAFETY: attaching this thread to the host silo (`null`).
                let previous = unsafe { PsAttachSiloToCurrentThread(host) };
                // SAFETY: `monitor` was registered by this thread at PASSIVE_LEVEL.
                let ok = unsafe { PsStartSiloMonitor(monitor) } == STATUS_SUCCESS
                    // SAFETY: `context` is a live referenced silo context.
                    && unsafe { PsInsertPermanentSiloContext(host, slot, context) }
                        == STATUS_SUCCESS
                    && permanent(slot) == (STATUS_SUCCESS, context)
                    && PsGetCurrentSilo().is_null();
                // SAFETY: `previous` is the exact token returned by `PsAttachSiloToCurrentThread` above.
                unsafe { PsDetachSiloFromCurrentThread(previous) };
                // SAFETY: release this thread's creating reference on `context`.
                unsafe { PsDereferenceSiloContext(context) };
                // SAFETY: `monitor` was registered by this thread and is not used again.
                unsafe { PsUnregisterSiloMonitor(monitor) };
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
