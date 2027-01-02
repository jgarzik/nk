//! [Callback objects](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/callback-objects):
//! a named place where drivers register routines and whoever owns the
//! condition calls them all (`ExCreateCallback`, `ExRegisterCallback`,
//! `ExUnregisterCallback`, `ExNotifyCallback`).
//!
//! A callback object is an object-manager object of type `Callback`,
//! and the ones with names live in `\Callback`. Its body is NK's own: a
//! list of registrations. A registration is a pool block that holds a
//! reference to its object; its address is the handle
//! `ExRegisterCallback` returns.
//!
//! One lock, [`LOCK`], covers every object's list and every
//! registration (`doc/LOCKING.md`). A notification holds it only
//! between routines: a routine is called with the lock dropped, at the
//! caller's IRQL, its registration marked busy so that unregistering
//! waits for it. Unregistering from inside the routine being called
//! therefore never returns, as on Windows.
//!
//! # The system's callback objects
//!
//! Windows makes `\Callback\SetSystemTime`, `\Callback\PowerState` and
//! `\Callback\ProcessorAdd` at start, and drivers open them without
//! asking for them to be created. NK makes them too. It never notifies
//! them: its time is not set, it has no power transitions, and no
//! processor is added after start.
//!
//! # What is not Windows'
//!
//! Creating a named object relative to a directory handle is refused
//! with `STATUS_NOT_IMPLEMENTED`; opening one that way works. A named
//! object made without `OBJ_PERMANENT` has no name, which is what is
//! left of its name on Windows once `ExCreateCallback` has closed the
//! handle it made the object with.

#![allow(non_snake_case)]

pub(super) use crate::kcore::seh::{self, Guard};
pub(super) use crate::kcore::{Rank, SpinLock, wait};
pub(super) use crate::memory::pool;
pub(super) use crate::object::object;
use core::ffi::c_void;
use core::mem::MaybeUninit;
pub(super) use nk_ntabi::ke::{KEVENT, LIST_ENTRY};
pub(super) use nk_ntabi::status::*;

/// Pool tag of registrations.
const TAG: u32 = u32::from_le_bytes(*b"CBRe");

/// The body of a callback object.
#[repr(C)]
pub(crate) struct Callback {
    /// The registrations, oldest first (`Opaque` because mutated under [`LOCK`]).
    registrations: object::Opaque<LIST_ENTRY>,
    /// Whether more than one routine may be registered.
    allow_multiple: bool,
}

// SAFETY: `CALLBACK_TYPE` bodies are `Callback` initialized before publication.
unsafe impl object::TypedBody for Callback {
    const TYPE: &'static object::ObjectType = &object::CALLBACK_TYPE;
}

// SAFETY: `Callback` has `registrations` wrapped in `Opaque<LIST_ENTRY>` (guarded
// by `LOCK`) and immutable `allow_multiple`, so `&Callback` is sound for all live refs.
unsafe impl object::SafeBody for Callback {}

/// Registry of live [`Callback`] bodies for safe opaque-pointer validation
/// (`AlpcRegisterCallbackInformation`).
struct LiveCallbacks(alloc::vec::Vec<object::Weak<Callback, LiveCallbacks>>);

// SAFETY: `callback_deleted` acquires `LIVE_CALLBACKS` and removes this
// `Callback` entry before the object body is freed.
unsafe impl object::WeakGuarded<LiveCallbacks> for Callback {}

/// Leaf registry of live `Callback` objects.
static LIVE_CALLBACKS: SpinLock<LiveCallbacks> =
    SpinLock::new(Rank::TableLeaf, LiveCallbacks(alloc::vec::Vec::new()));

/// `CALLBACK_TYPE` delete procedure: unlink the dying `Callback` from
/// [`LIVE_CALLBACKS`] before its body is freed.
///
/// # Safety
/// Called by the object manager with the body pointer of a dying `CALLBACK_TYPE`
/// object before its allocation is freed.
unsafe extern "C" fn callback_deleted(body: *mut c_void) {
    let mut live = LIVE_CALLBACKS.lock();
    live.0.retain(|w| !w.matches_addr(body.addr()));
}

/// Safely validate an opaque `Callback` body address and return a counted
/// [`object::ObRef<Callback>`] if it names a live `Callback` object.
pub(crate) fn lookup_by_addr(addr: usize) -> Option<object::ObRef<Callback>> {
    if addr == 0 {
        return None;
    }
    let live = LIVE_CALLBACKS.lock();
    let weak = live.0.iter().find(|w| w.matches_addr(addr)).copied()?;
    // SAFETY: `weak` resides in `LIVE_CALLBACKS`, which `callback_deleted`
    // acquires to unlink every `Callback` before freeing it.
    unsafe { weak.upgrade(live.witness()) }
}

/// One registered routine.
#[repr(C)]
pub(crate) struct Registration {
    /// First: a registration is found from its place in the list.
    links: LIST_ENTRY,
    /// The object, which the registration holds a reference to.
    callback: *mut Callback,
    function: usize,
    context: usize,
    /// Notifications in the middle of calling the routine.
    busy: u32,
    /// The event of the thread unregistering this, once it waits for
    /// `busy` to be nothing; from then on no notification calls the
    /// routine.
    leaving: *mut KEVENT,
}

/// Every callback object's list of registrations, and every
/// registration's `busy` and `leaving`.
static LOCK: SpinLock<()> = SpinLock::new(Rank::Callbacks, ());

/// The names of the callback objects Windows makes at start.
const SYSTEM: [&str; 3] = [
    "\\Callback\\SetSystemTime",
    "\\Callback\\PowerState",
    "\\Callback\\ProcessorAdd",
];

/// Pointers to the permanent system callback objects created by [`init`],
/// scanned by the driver unload sweep.
static SYSTEM_OBJECTS: [crate::lib::kcore::BootOncePtr<Callback>; SYSTEM.len()] =
    [const { crate::lib::kcore::BootOncePtr::new() }; SYSTEM.len()];

fn wide(text: &str) -> alloc::vec::Vec<u16> {
    text.encode_utf16().collect()
}

/// A new callback object, with one reference: unnamed, or to be given
/// the name `leaf` in a directory.
pub(super) fn create(
    leaf: Option<&[u16]>,
    allow_multiple: bool,
) -> Option<object::ObRef<Callback>> {
    let init = object::InitPinned::infallible(
        Callback {
            registrations: object::Opaque::zeroed(),
            allow_multiple,
        },
        |placed| {
            placed.init_list_head(|c| &c.registrations);
            Ok(())
        },
    );
    let obj = match leaf {
        Some(leaf) => object::create_named_in_place(leaf, init),
        None => object::create_in_place(init),
    }?;
    {
        let mut live = LIVE_CALLBACKS.lock();
        let weak = object::Weak::new(&obj, live.witness());
        if live.0.try_reserve(1).is_err() {
            drop(live);
            return None;
        }
        live.0.push(weak);
    }
    Some(obj)
}

/// Make a callback object that has the name `path` for good. The
/// namespace keeps the reference the object was made with.
pub(super) fn create_permanent(
    path: &[u16],
    allow_multiple: bool,
) -> Result<*mut Callback, NtError> {
    let obj = create(Some(crate::object::leaf(path)), allow_multiple)
        .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let raw = obj.as_ptr();
    // SAFETY: `obj` was created with `path`'s last component as its name; on
    // success the namespace assumes ownership of `obj`'s reference, and on
    // failure `obj` drops via RAII.
    let st = unsafe { crate::object::insert(path, raw.cast()) };
    NtSuccess::from_status(st)?;
    Ok(obj.into_typed_raw())
}

/// Register `CALLBACK_TYPE`'s `Kind<Callback>` metadata and delete procedure
/// during early boot.
pub(crate) fn register_object_types() {
    // SAFETY: called once during single-threaded early boot before concurrent callback creation.
    unsafe {
        object::Kind::<Callback>::new().register(object::TypeProcedures {
            delete: Some(callback_deleted),
            delete_at_dispatch: true,
            ..Default::default()
        });
    }
}

/// Make the callback objects Windows has from the start.
pub(crate) fn init() -> Result<(), &'static str> {
    for (slot, name) in SYSTEM_OBJECTS.iter().zip(SYSTEM) {
        let body = create_permanent(&wide(name), true)
            .map_err(|_| "cannot make the system's callback objects")?;
        slot.init(body);
    }
    Ok(())
}

/// Check whether any registration on the permanent system callback objects
/// points into `[base, end)` (driver-unload sweep).
pub(crate) fn check_range_unused(base: u64, end: u64) -> usize {
    let mut hits = 0usize;
    let _lock = LOCK.lock();
    for slot in &SYSTEM_OBJECTS {
        let Some(cb) = slot.try_get() else {
            continue;
        };
        // SAFETY: `cb` is a permanent system `Callback` object.
        let head = unsafe { (*cb).registrations.as_ptr() };
        // SAFETY: `head` is an initialized circular `LIST_ENTRY` guarded by `LOCK`.
        let mut at = unsafe { (*head).Flink };
        while at != head {
            let reg = at.cast::<Registration>();
            // SAFETY: every node on `registrations` is an initialized `Registration` guarded by `LOCK`.
            let func = unsafe { (*reg).function } as u64;
            if func >= base && func < end {
                hits += 1;
            }
            // SAFETY: `at` is a live `LIST_ENTRY` on `registrations` guarded by `LOCK`.
            at = unsafe { (*at).Flink };
        }
    }
    hits
}

/// Open an existing named [`Callback`] object in the object namespace (kernel mode).
pub(crate) fn open_by_name(path: &[u16]) -> Result<object::ObRef<Callback>, NtError> {
    crate::object::open_kernel_by_name_typed::<Callback>(
        path,
        nk_ntabi::ob::OBJ_CASE_INSENSITIVE | nk_ntabi::ob::OBJ_KERNEL_HANDLE,
    )
}

/// Register `function(context, arg1, arg2)` on `callback`.
///
/// # Safety
/// `function` must be a valid callback routine callable with `context` until
/// unregistered via [`unregister`].
pub(crate) unsafe fn register(
    callback: &Callback,
    function: usize,
    context: usize,
) -> *mut Registration {
    let cb_ptr = core::ptr::from_ref(callback).cast_mut();
    let Ok(mut reg_box) = pool::PoolBox::try_new(
        TAG,
        Registration {
            links: LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
            callback: cb_ptr,
            function,
            context,
            busy: 0,
            leaving: core::ptr::null_mut(),
        },
    ) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `callback` is a live `Callback` OB body.
    let cb_ref = unsafe { object::ObRef::<Callback>::new_typed(cb_ptr) };
    let registered = {
        let head = cb_ref.registrations.as_ptr();
        let _lock = LOCK.lock();
        // SAFETY: `head` is an initialized circular `LIST_ENTRY` guarded by `LOCK`.
        let last = unsafe { (*head).Blink };
        if last != head && !cb_ref.allow_multiple {
            false
        } else {
            let reg_ptr = core::ptr::from_mut(&mut *reg_box);
            // SAFETY: `head` is valid under `LOCK`; `reg_ptr` is unlinked and uniquely owned.
            unsafe { super::list::insert_tail(head, reg_ptr.cast()) };
            true
        }
    };
    if registered {
        // Transfer both the OB reference and the `PoolBox` to the registration handle.
        let _ = cb_ref.into_typed_raw();
        return reg_box.into_raw();
    }
    core::ptr::null_mut()
}

/// Unregister a callback registration created by [`register`], waiting for
/// any in-flight invocation to complete.
///
/// # Safety
/// `registration` came from [`register`] and is unregistered once.
pub(crate) unsafe fn unregister(registration: *mut Registration) {
    let mut storage = MaybeUninit::<KEVENT>::uninit();
    let event = storage.as_mut_ptr();
    loop {
        {
            let _lock = LOCK.lock();
            // SAFETY: caller guarantees `registration` is live; `LOCK` guards `busy`.
            let busy = unsafe { (*registration).busy };
            if busy == 0 {
                let links = registration
                    .wrapping_byte_add(core::mem::offset_of!(Registration, links))
                    .cast::<LIST_ENTRY>();
                // SAFETY: `registration` is linked on its callback list and `LOCK` is held.
                unsafe { super::list::remove_entry(links) };
                break;
            }
            // The frame stays until the last call under way sets the event.
            // SAFETY: `event` points to stack-local `MaybeUninit<KEVENT>` storage.
            unsafe { wait::init_event_raw(event, crate::kcore::EventKind::Synchronization, false) };
            // SAFETY: `LOCK` guards `leaving` and `event` remains live until signaled.
            unsafe { (*registration).leaving = event };
        }
        // SAFETY: `event` was initialized above and lives on this stack frame.
        unsafe { wait::wait(Some(event.cast()), None) };
    }
    // SAFETY: `registration` was unlinked with `busy == 0` so this caller owns it exclusively.
    let reg_box = unsafe { pool::PoolBox::from_raw(registration) };
    // SAFETY: adopts and drops the `Callback` reference taken in `register`.
    let cb_ref = unsafe { object::ObRef::<Callback>::adopt_typed(reg_box.callback) };
    drop(cb_ref);
    drop(reg_box);
}

const PROCESSOR_ADD_PATH: [u16; 22] = {
    let text = b"\\Callback\\ProcessorAdd";
    let mut wide = [0u16; 22];
    let mut i = 0;
    while i < text.len() {
        wide[i] = text[i] as u16;
        i += 1;
    }
    wide
};

/// Register a callback on `\Callback\ProcessorAdd`, returning an opaque
/// registration handle (or null on failure). Registered with `kcore::smp` at
/// boot so `KeRegisterProcessorChangeCallback` stays decoupled from `executive`.
///
/// # Safety
/// `function` may be called with `context` until unregistered.
pub(crate) unsafe fn register_processor_add(function: usize, context: usize) -> *mut c_void {
    let Ok(object) = open_by_name(&PROCESSOR_ADD_PATH) else {
        return core::ptr::null_mut();
    };
    // SAFETY: caller guarantees `function` is callable with `context`; `object` stays alive through `register`.
    let reg = unsafe { register(&object, function, context) };
    drop(object);
    reg.cast()
}

/// Unregister a registration returned by [`register_processor_add`].
///
/// # Safety
/// `registration` came from [`register_processor_add`] and is unregistered once.
pub(crate) unsafe fn unregister_processor_add(registration: *mut c_void) {
    if !registration.is_null() {
        // SAFETY: per the contract.
        unsafe { unregister(registration.cast::<Registration>()) };
    }
}

/// One call of a registration's routine is over: under the lock, count
/// it off, and answer the event to set if a thread unregistering waits
/// for that.
///
/// # Safety
/// `registration` is live and counted busy by the caller, which holds
/// the lock.
pub(super) unsafe fn called(registration: *mut Registration) -> *mut KEVENT {
    // SAFETY: caller holds `LOCK` and guarantees `registration` is live and busy.
    let busy = unsafe { (*registration).busy } - 1;
    // SAFETY: caller holds `LOCK` and guarantees `registration` is live.
    unsafe { (*registration).busy = busy };
    if busy == 0 {
        // SAFETY: caller holds `LOCK` and guarantees `registration` is live.
        unsafe { (*registration).leaving }
    } else {
        core::ptr::null_mut()
    }
}

/// What a notification owes if a routine does not return: its
/// registration is no longer busy.
///
/// # Safety
/// `registration` is a registration the unwound call had counted busy.
unsafe fn abandoned(registration: *mut c_void) {
    let waiter = {
        let _lock = LOCK.lock();
        // SAFETY: `LOCK` is held and `registration` was counted busy by the unwound call.
        unsafe { called(registration.cast()) }
    };
    if !waiter.is_null() {
        // SAFETY: `waiter` is the unregistering thread's stack `KEVENT` waiting for `busy == 0`.
        unsafe { wait::set_event_raw(waiter, 0) };
    }
}

/// Notify every routine registered with `callback` (`argument1`,
/// `argument2`), oldest first, at the caller's IRQL.
pub(crate) fn notify(callback: &Callback, argument1: usize, argument2: usize) {
    // An event owed to a thread unregistering, set at the next moment
    // the lock is not held.
    let mut owed = core::ptr::null_mut::<KEVENT>();
    let head = callback.registrations.as_ptr();
    let mut lock = LOCK.lock();
    // SAFETY: `head` is an initialized circular `LIST_ENTRY` guarded by `LOCK`.
    let mut at = unsafe { (*head).Flink };
    while at != head {
        let registration = at.cast::<Registration>();
        // SAFETY: `registration` is linked on `registrations` and `LOCK` is held.
        let leaving = unsafe { (*registration).leaving };
        if leaving.is_null() {
            // SAFETY: `LOCK` guards `busy` on this live `Registration`.
            unsafe { (*registration).busy += 1 };
            // SAFETY: `function` is an immutable initialized field of the live `Registration`.
            let function = unsafe { (*registration).function };
            // SAFETY: `context` is an immutable initialized field of the live `Registration`.
            let context = unsafe { (*registration).context };
            drop(lock);
            let prev_owed = core::mem::replace(&mut owed, core::ptr::null_mut());
            if !prev_owed.is_null() {
                // SAFETY: `prev_owed` is the unregistering thread's stack `KEVENT` waiting on `busy == 0`.
                unsafe { wait::set_event_raw(prev_owed, 0) };
            }
            // The driver's routine, with no lock held. If it does
            // not return, the registration is counted off all the
            // same.
            // SAFETY: `function` and `context` were registered on `callback`; `abandoned`
            // decrements `busy` if the callback raises an exception.
            unsafe {
                seh::call(
                    function,
                    [context, argument1, argument2, 0],
                    &Guard::Undo {
                        undo: abandoned,
                        context: registration.cast(),
                    },
                );
            }
            lock = LOCK.lock();
            // SAFETY: `LOCK` is re-acquired and `registration` stayed pinned while `busy > 0`.
            owed = unsafe { called(registration) };
        }
        // SAFETY: `at` remains linked under `LOCK` (`unregister` cannot unlink while `busy > 0`
        // and we have not dropped `lock` since `called`).
        at = unsafe { (*at).Flink };
    }
    drop(lock);
    if !owed.is_null() {
        // SAFETY: `owed` is the unregistering thread's stack `KEVENT` waiting on `busy == 0`.
        unsafe { wait::set_event_raw(owed, 0) };
    }
}

#[cfg(feature = "selftest")]
/// A routine for the test: add its context and arguments up.
extern "C" fn tally(context: *mut c_void, argument1: *mut c_void, argument2: *mut c_void) {
    TALLY.fetch_add(
        context.addr() + argument1.addr() * 16 + argument2.addr() * 256,
        core::sync::atomic::Ordering::AcqRel,
    );
}

#[cfg(feature = "selftest")]
static TALLY: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "selftest")]
#[allow(deprecated)]
/// Routines registered with an object are called with their contexts
/// and the notification's arguments until unregistered; an object for
/// one routine takes one; and the system's objects are found by name.
/// Returns the routines called.
pub(crate) fn self_test() -> Result<u32, &'static str> {
    use core::sync::atomic::Ordering;
    use nk_ntabi::io::UNICODE_STRING;
    use nk_ntabi::ob::OBJECT_ATTRIBUTES;
    let none = core::ptr::null_mut::<c_void>();
    let number = |n: usize| core::ptr::without_provenance_mut::<c_void>(n);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "OBJECT_ATTRIBUTES fits in u32"
    )]
    let attr_len = size_of::<OBJECT_ATTRIBUTES>() as u32;
    let attributes = |name: *const UNICODE_STRING| OBJECT_ATTRIBUTES {
        Length: attr_len,
        RootDirectory: none,
        ObjectName: name,
        Attributes: 0x40,
        SecurityDescriptor: none,
        SecurityQualityOfService: none,
    };
    let counted = |text: &mut [u16]| {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "test names are short UTF-16 literals"
        )]
        let byte_len = (text.len() * 2) as u16;
        UNICODE_STRING {
            Length: byte_len,
            MaximumLength: byte_len,
            Buffer: text.as_mut_ptr(),
        }
    };
    TALLY.store(0, Ordering::Release);
    // `ExCreateCallback` with attributes that name `name`, or nothing.
    let open = |out: *mut *mut Callback, name: *const UNICODE_STRING, create: u8, many: u8| {
        let attributes = attributes(name);
        // SAFETY: `out` is a local of the test's, and the attributes are
        // initialised.
        unsafe { super::exports::ExCreateCallback(out, &raw const attributes, create, many) }
    };
    // The system's object, by name, without creating.
    let mut name = wide("\\Callback\\PowerState");
    let name = counted(&mut name);
    let mut system = core::ptr::null_mut::<Callback>();
    if open(&raw mut system, &raw const name, 0, 1) != STATUS_SUCCESS || system.is_null() {
        return Err("\\Callback\\PowerState was not found by name");
    }
    let mut again = core::ptr::null_mut::<Callback>();
    let found = open(&raw mut again, &raw const name, 1, 1);
    if found == STATUS_SUCCESS {
        // SAFETY: `again` holds a reference returned by `ExCreateCallback`.
        unsafe { object::dereference(again.cast()) };
    }
    // SAFETY: `system` holds a reference returned by `ExCreateCallback`.
    unsafe { object::dereference(system.cast()) };
    if found != STATUS_SUCCESS || again != system {
        return Err("opening a callback object that exists made another");
    }
    let mut absent = wide("\\Callback\\NkNoSuchCallback");
    let absent = counted(&mut absent);
    let mut nothing = core::ptr::null_mut::<Callback>();
    if open(&raw mut nothing, &raw const absent, 0, 1) != STATUS_OBJECT_NAME_NOT_FOUND
        || open(&raw mut nothing, core::ptr::null(), 0, 1) != STATUS_UNSUCCESSFUL
    {
        return Err("a callback object that is not there was opened");
    }

    // An object of the test's own, for many routines.
    let mut many = core::ptr::null_mut::<Callback>();
    if open(&raw mut many, core::ptr::null(), 1, 1) != STATUS_SUCCESS {
        return Err("ExCreateCallback did not make an unnamed object");
    }
    let routine = tally as *const c_void;
    // SAFETY: `many` is a live `Callback` object and `tally` is a static `extern "C"` fn.
    let first = unsafe { super::exports::ExRegisterCallback(many, routine, number(1)) };
    // SAFETY: `many` is a live `Callback` object and `tally` is a static `extern "C"` fn.
    let second = unsafe { super::exports::ExRegisterCallback(many, routine, number(2)) };
    let result = (|| {
        if first.is_null() || second.is_null() {
            return Err("two routines could not be registered");
        }
        // SAFETY: `many` is a live `Callback` object owned by this test.
        unsafe { super::exports::ExNotifyCallback(many, number(3), number(4)) };
        // Both contexts, and the arguments twice.
        if TALLY.swap(0, Ordering::AcqRel) != 3 + 2 * (3 * 16 + 4 * 256) {
            return Err("a notification did not call both routines with their arguments");
        }
        Ok(())
    })();
    if !first.is_null() {
        // SAFETY: `first` came from `ExRegisterCallback` and is unregistered once.
        unsafe { super::exports::ExUnregisterCallback(first) };
    }
    // SAFETY: `many` is a live `Callback` object owned by this test.
    unsafe { super::exports::ExNotifyCallback(many, number(1), none) };
    let one = TALLY.swap(0, Ordering::AcqRel);
    if !second.is_null() {
        // SAFETY: `second` came from `ExRegisterCallback` and is unregistered once.
        unsafe { super::exports::ExUnregisterCallback(second) };
    }
    // SAFETY: `many` is a live `Callback` object owned by this test.
    unsafe { super::exports::ExNotifyCallback(many, number(1), none) };
    // SAFETY: null callback object is explicitly a no-op.
    unsafe { super::exports::ExNotifyCallback(core::ptr::null_mut(), none, none) };
    let nobody = TALLY.swap(0, Ordering::AcqRel);
    // SAFETY: releases the reference returned by `ExCreateCallback`.
    unsafe { object::dereference(many.cast()) };
    result?;
    if one != 2 + 16 || nobody != 0 {
        return Err("an unregistered routine was called, or a registered one was not");
    }

    // An object for one routine takes one.
    let mut single = core::ptr::null_mut::<Callback>();
    if open(&raw mut single, core::ptr::null(), 1, 0) != STATUS_SUCCESS {
        return Err("ExCreateCallback did not make an object for one routine");
    }
    // SAFETY: `single` is a live `Callback` object and `tally` is a static `extern "C"` fn.
    let only = unsafe { super::exports::ExRegisterCallback(single, routine, number(1)) };
    // SAFETY: `single` is a live `Callback` object and `tally` is a static `extern "C"` fn.
    let refused = unsafe { super::exports::ExRegisterCallback(single, routine, number(2)) };
    if !refused.is_null() {
        // SAFETY: `refused` came from `ExRegisterCallback` and is unregistered once.
        unsafe { super::exports::ExUnregisterCallback(refused) };
    }
    if !only.is_null() {
        // SAFETY: `only` came from `ExRegisterCallback` and is unregistered once.
        unsafe { super::exports::ExUnregisterCallback(only) };
    }
    // SAFETY: releases the reference returned by `ExCreateCallback`.
    unsafe { object::dereference(single.cast()) };
    if only.is_null() || !refused.is_null() {
        return Err("an object for one routine did not take exactly one");
    }
    Ok(3)
}
