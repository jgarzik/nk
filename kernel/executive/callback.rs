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

use crate::kcore::seh::{self, Guard};
use crate::kcore::{Rank, SpinLock, wait};
use crate::memory::pool;
use crate::object::object;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use nk_ntabi::ke::{KEVENT, LIST_ENTRY};
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::status::*;

/// Pool tag of registrations.
const TAG: u32 = u32::from_le_bytes(*b"CBRe");

/// `OBJ_PERMANENT`.
use nk_ntabi::ob::OBJ_PERMANENT;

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
static SYSTEM_OBJECTS: [nk_kcore::BootOncePtr<Callback>; SYSTEM.len()] =
    [const { nk_kcore::BootOncePtr::new() }; SYSTEM.len()];

fn wide(text: &str) -> alloc::vec::Vec<u16> {
    text.encode_utf16().collect()
}

/// A new callback object, with one reference: unnamed, or to be given
/// the name `leaf` in a directory.
fn create(leaf: Option<&[u16]>, allow_multiple: bool) -> Option<object::ObRef<Callback>> {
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
    match leaf {
        Some(leaf) => object::create_named_in_place(leaf, init),
        None => object::create_in_place(init),
    }
}

/// Make a callback object that has the name `path` for good. The
/// namespace keeps the reference the object was made with.
fn create_permanent(path: &[u16], allow_multiple: bool) -> Result<*mut Callback, NTSTATUS> {
    let obj = create(Some(crate::object::leaf(path)), allow_multiple)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let raw = obj.as_ptr();
    // SAFETY: `obj` was created with `path`'s last component as its name; on
    // success the namespace assumes ownership of `obj`'s reference, and on
    // failure `obj` drops via RAII.
    match unsafe { crate::object::insert(path, raw.cast()) } {
        STATUS_SUCCESS => Ok(obj.into_typed_raw()),
        status => Err(status),
    }
}

/// Register `CALLBACK_TYPE`'s `Kind<Callback>` metadata during early boot.
pub(crate) fn register_object_types() {
    object::Kind::<Callback>::new().register_plain();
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

/// [`ExCreateCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-excreatecallback):
/// open the callback object the attributes name, or make one if there
/// is none and `create` says to. The caller gets a reference, to drop
/// with `ObDereferenceObject`.
///
/// Partial: see the top of the file.
///
/// # Safety
/// `callback_object` is writable and `object_attributes` points to
/// initialised `OBJECT_ATTRIBUTES`.
pub(crate) unsafe extern "C" fn ExCreateCallback(
    callback_object: *mut *mut Callback,
    object_attributes: *const OBJECT_ATTRIBUTES,
    create: u8,
    allow_multiple_callbacks: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `object_attributes` points to initialized `OBJECT_ATTRIBUTES`.
    let oa = unsafe { object_attributes.read_unaligned() };
    let (root, name, attributes) = (oa.RootDirectory, oa.ObjectName, oa.Attributes);
    // SAFETY: per the contract, a counted string or null.
    let path = (!name.is_null()).then(|| unsafe { crate::rtl::copy_unicode(name) });
    // An object of that name, if there is one.
    let mut status = STATUS_UNSUCCESSFUL;
    if let Some(path) = &path {
        // SAFETY: `ExCreateCallback` is a kernel-mode driver export.
        let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
        match crate::object::open_by_name(
            nk_ntabi::ob::Handle::from_raw(root),
            path,
            attributes,
            Some(&object::CALLBACK_TYPE),
            0,
            &rq,
            crate::object::ParseContext::None,
        ) {
            Ok((body, _)) => {
                // SAFETY: per the contract; the reference is the driver's.
                unsafe { callback_object.write_unaligned(body.into_raw().cast()) };
                return STATUS_SUCCESS;
            }
            Err(why) => status = why,
        }
    }
    if create == 0 {
        return status;
    }
    let allow_multiple = allow_multiple_callbacks != 0;
    let made = match &path {
        Some(_) if !root.is_null() => Err(STATUS_NOT_IMPLEMENTED),
        Some(path) if attributes & OBJ_PERMANENT != 0 => {
            create_permanent(path, allow_multiple).map(|body| {
                // SAFETY: the permanent namespace entry keeps `body` alive;
                // take a second reference and transfer it to the caller.
                unsafe { object::ObRef::new_typed(body) }.into_typed_raw()
            })
        }
        _ => self::create(None, allow_multiple)
            .map(object::ObRef::into_typed_raw)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES),
    };
    match made {
        Ok(body) => {
            // SAFETY: per the contract.
            unsafe { callback_object.write_unaligned(body) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// Open an existing named [`Callback`] object in the object namespace (kernel mode).
pub(crate) fn open_by_name(path: &[u16]) -> Result<object::ObRef<Callback>, NTSTATUS> {
    // SAFETY: kernel-mode interior open.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    let (body, _) = crate::object::open_by_name(
        nk_ntabi::ob::Handle::NULL,
        path,
        nk_ntabi::ob::OBJ_CASE_INSENSITIVE | nk_ntabi::ob::OBJ_KERNEL_HANDLE,
        Some(&object::CALLBACK_TYPE),
        0,
        &rq,
        crate::object::ParseContext::None,
    )?;
    // SAFETY: `open_by_name` enforced `CALLBACK_TYPE`.
    Ok(unsafe { object::ObRef::adopt_typed(body.into_raw().cast()) })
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

/// [`ExRegisterCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exregistercallback):
/// have `callback_function(context, argument1, argument2)` called at
/// every notification of the object. Returns what to unregister with;
/// null if there is no memory, or the object takes one routine and has
/// one.
///
/// # Safety
/// `callback_object` is a callback object the caller holds a reference
/// to; the routine may be called so until it is unregistered.
#[deprecated(note = "NT export shim; interior code must call `executive::callback::register`")]
pub(crate) unsafe extern "C" fn ExRegisterCallback(
    callback_object: *mut Callback,
    callback_function: *const c_void,
    callback_context: *mut c_void,
) -> *mut Registration {
    // SAFETY: caller guarantees `callback_object` is a live `Callback` (`SafeBody`).
    let cb = unsafe { &*callback_object };
    // SAFETY: caller guarantees `callback_function` is valid with `callback_context` until unregistered.
    unsafe { register(cb, callback_function.addr(), callback_context.addr()) }
}

/// [`ExUnregisterCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exunregistercallback):
/// stop the routine being called, waiting for any call of it that is
/// under way. For below `DISPATCH_LEVEL`, and not for the routine
/// itself.
///
/// # Safety
/// `callback_registration` came from `ExRegisterCallback` and is
/// unregistered once.
#[deprecated(note = "NT export shim; interior code must call `executive::callback::unregister`")]
pub(crate) unsafe extern "C" fn ExUnregisterCallback(callback_registration: *mut Registration) {
    // SAFETY: per the contract.
    unsafe { unregister(callback_registration) };
}

/// One call of a registration's routine is over: under the lock, count
/// it off, and answer the event to set if a thread unregistering waits
/// for that.
///
/// # Safety
/// `registration` is live and counted busy by the caller, which holds
/// the lock.
unsafe fn called(registration: *mut Registration) -> *mut KEVENT {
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

/// [`ExNotifyCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exnotifycallback):
/// call every routine registered with the object, oldest first, each
/// with its own context and these two arguments, at the caller's IRQL.
///
/// # Safety
/// `callback_object` is null or a callback object the caller holds a
/// reference to.
pub(crate) unsafe extern "C" fn ExNotifyCallback(
    callback_object: *mut Callback,
    argument1: *mut c_void,
    argument2: *mut c_void,
) {
    if callback_object.is_null() {
        return;
    }
    // SAFETY: per the contract, `callback_object` is a live `Callback` (`SafeBody`).
    notify(
        unsafe { &*callback_object },
        argument1.addr(),
        argument2.addr(),
    );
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
        unsafe { ExCreateCallback(out, &raw const attributes, create, many) }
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
    let first = unsafe { ExRegisterCallback(many, routine, number(1)) };
    // SAFETY: `many` is a live `Callback` object and `tally` is a static `extern "C"` fn.
    let second = unsafe { ExRegisterCallback(many, routine, number(2)) };
    let result = (|| {
        if first.is_null() || second.is_null() {
            return Err("two routines could not be registered");
        }
        // SAFETY: `many` is a live `Callback` object owned by this test.
        unsafe { ExNotifyCallback(many, number(3), number(4)) };
        // Both contexts, and the arguments twice.
        if TALLY.swap(0, Ordering::AcqRel) != 3 + 2 * (3 * 16 + 4 * 256) {
            return Err("a notification did not call both routines with their arguments");
        }
        Ok(())
    })();
    if !first.is_null() {
        // SAFETY: `first` came from `ExRegisterCallback` and is unregistered once.
        unsafe { ExUnregisterCallback(first) };
    }
    // SAFETY: `many` is a live `Callback` object owned by this test.
    unsafe { ExNotifyCallback(many, number(1), none) };
    let one = TALLY.swap(0, Ordering::AcqRel);
    if !second.is_null() {
        // SAFETY: `second` came from `ExRegisterCallback` and is unregistered once.
        unsafe { ExUnregisterCallback(second) };
    }
    // SAFETY: `many` is a live `Callback` object owned by this test.
    unsafe { ExNotifyCallback(many, number(1), none) };
    // SAFETY: null callback object is explicitly a no-op.
    unsafe { ExNotifyCallback(core::ptr::null_mut(), none, none) };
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
    let only = unsafe { ExRegisterCallback(single, routine, number(1)) };
    // SAFETY: `single` is a live `Callback` object and `tally` is a static `extern "C"` fn.
    let refused = unsafe { ExRegisterCallback(single, routine, number(2)) };
    if !refused.is_null() {
        // SAFETY: `refused` came from `ExRegisterCallback` and is unregistered once.
        unsafe { ExUnregisterCallback(refused) };
    }
    if !only.is_null() {
        // SAFETY: `only` came from `ExRegisterCallback` and is unregistered once.
        unsafe { ExUnregisterCallback(only) };
    }
    // SAFETY: releases the reference returned by `ExCreateCallback`.
    unsafe { object::dereference(single.cast()) };
    if only.is_null() || !refused.is_null() {
        return Err("an object for one routine did not take exactly one");
    }
    Ok(3)
}
