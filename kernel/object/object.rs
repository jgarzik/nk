//! Objects with a header: a reference count, a handle count and a type.
//!
//! What the object manager allocates has an `OBJECT_HEADER` in front of
//! it, laid out as on Windows. A pointer to an object is a pointer to
//! its body; the header is found by stepping back. An object lives until
//! its last reference is dropped: handles hold references, and so does
//! anything that was given a pointer by `ObReferenceObjectByHandle`.
//!
//! An object made to be named has an `OBJECT_HEADER_NAME_INFO` in front
//! of its header, which the header's `InfoMask` says, as on Windows.
//! One pool block holds the name information, the header, the body and
//! the characters of the name, in that order.
//!
//! A type is an `OBJECT_TYPE` laid out as on Windows. A driver names a
//! type by the value of a variable it imports (`*ExEventObjectType`),
//! the type's address. An object's header names its type the way
//! Windows 10 does: by the type's index, hidden behind a cookie chosen
//! at boot and a byte of the header's own address.
//!
//! The kernel's own types are statics. A driver may make more
//! (`ObCreateObjectType`); those are listed after them, by index.

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

use crate::kcore::irql;
use crate::kcore::seh::{DriverCall, DriverFn, DriverSig, Guard, Unhandled};
use crate::memory::pool;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI64, AtomicPtr, Ordering};
use nk_ntabi::ex::{CRITICAL_WORK_QUEUE, WORK_QUEUE_ITEM};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::ob::{
    GENERIC_MAPPING, OB_CLOSE_METHOD, OB_DELETE_METHOD, OB_INFOMASK_NAME, OBJECT_BODY,
    OBJECT_HEADER, OBJECT_HEADER_NAME_INFO, OBJECT_TYPE, OBJECT_TYPE_INITIALIZER,
};
pub(crate) use nk_ntabi::ob::{
    OB_OKAYTOCLOSE_METHOD, OB_OPEN_METHOD, OB_PARSE_METHOD, OB_QUERYNAME_METHOD, OB_SECURITY_METHOD,
};
use nk_ntabi::ob::{
    OB_TYPE_MAINTAIN_HANDLE_COUNT as MAINTAIN_HANDLE_COUNT,
    OB_TYPE_SECURITY_REQUIRED as SECURITY_REQUIRED,
};
use nk_ntabi::status::*;
use nk_object::header::{FIRST_TYPE_INDEX, type_index};

/// Pool tag of object-manager allocations.
const TAG: u32 = u32::from_le_bytes(*b"ObNK");

/// Compute the `OBJECT_HEADER` pointer preceding an object body pointer.
macro_rules! header {
    ($body:expr) => {{
        let body: *mut u8 = $body;
        body.wrapping_byte_sub(nk_ntabi::ob::OBJECT_BODY)
            .cast::<nk_ntabi::ob::OBJECT_HEADER>()
    }};
}
pub(super) use header;

/// Where an object waiting to be deleted names the next one (`NextToFree`
/// shares storage with `HandleCount`).
macro_rules! next_to_free {
    ($body:expr) => {{
        let body: *mut u8 = $body;
        header!(body)
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::ob::OBJECT_HEADER,
                HandleCount
            ))
            .cast::<*mut u8>()
    }};
}

/// A kind of object. Wrapped in `UnsafeCell` so static types live in writable
/// `.data`: `win32kbase.sys` updates `TypeInfo.{GenericMapping,ValidAccessMask,
/// Default*PoolCharge}` in place on `ExWindowStationObjectType`,
/// `ExDesktopObjectType`, `ExCompositionObjectType`, etc. during initialization.
#[repr(transparent)]
pub(crate) struct ObjectType(UnsafeCell<OBJECT_TYPE>);

// SAFETY: `ObjectType` statics live for `'static`; driver in-place updates to
// `TypeInfo` happen once during single-threaded subsystem initialization before
// concurrent object creation on that type.
unsafe impl Sync for ObjectType {}

/// A type's name, as UTF-16.
const fn wide<const N: usize>(name: &[u8; N]) -> [u16; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = name[i] as u16;
        i += 1;
    }
    out
}

impl ObjectType {
    /// The type numbered `index`, called `name`. `delete` is called
    /// with the body when the last reference has gone, before the
    /// object's memory is freed: it gives up what the object owns.
    const fn new(index: u8, name: &'static [u16], delete: Option<OB_DELETE_METHOD>) -> Self {
        const EMPTY: LIST_ENTRY = LIST_ENTRY {
            Flink: core::ptr::null_mut(),
            Blink: core::ptr::null_mut(),
        };
        assert!(name.len() * 2 <= u16::MAX as usize);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "name byte length asserted to fit in u16 above"
        )]
        let name_bytes = (name.len() * 2) as u16;
        const { assert!(size_of::<OBJECT_TYPE_INITIALIZER>() <= u16::MAX as usize) };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "OBJECT_TYPE_INITIALIZER size compile-time asserted to fit in u16"
        )]
        let init_len = size_of::<OBJECT_TYPE_INITIALIZER>() as u16;
        Self(UnsafeCell::new(OBJECT_TYPE {
            TypeList: EMPTY,
            Name: UNICODE_STRING {
                Length: name_bytes,
                MaximumLength: name_bytes,
                Buffer: name.as_ptr().cast_mut(),
            },
            DefaultObject: core::ptr::null_mut(),
            Index: index,
            TotalNumberOfObjects: 0,
            TotalNumberOfHandles: 0,
            HighWaterNumberOfObjects: 0,
            HighWaterNumberOfHandles: 0,
            TypeInfo: OBJECT_TYPE_INITIALIZER {
                Length: init_len,
                ObjectTypeFlags: 0,
                ObjectTypeCode: 0,
                InvalidAttributes: 0,
                GenericMapping: GENERIC_MAPPING {
                    GenericRead: 0,
                    GenericWrite: 0,
                    GenericExecute: 0,
                    GenericAll: 0,
                },
                ValidAccessMask: 0,
                RetainAccess: 0,
                PoolType: 0,
                DefaultPagedPoolCharge: 0,
                DefaultNonPagedPoolCharge: 0,
                DumpProcedure: DriverFn::NULL,
                OpenProcedure: DriverFn::NULL,
                CloseProcedure: DriverFn::NULL,
                DeleteProcedure: DriverFn::new(delete),
                ParseProcedure: DriverFn::NULL,
                SecurityProcedure: DriverFn::NULL,
                QueryNameProcedure: DriverFn::NULL,
                OkayToCloseProcedure: DriverFn::NULL,
                WaitObjectFlagMask: 0,
                WaitObjectFlagOffset: 0,
                WaitObjectPointerOffset: 0,
            },
            TypeLock: 0,
            Key: 0,
            CallbackList: EMPTY,
        }))
    }

    /// Raw pointer to the underlying `OBJECT_TYPE` (never forms `&OBJECT_TYPE`
    /// because drivers such as `win32kbase.sys` may mutate `TypeInfo` in place).
    #[inline]
    fn raw_ptr(&self) -> *const OBJECT_TYPE {
        self.0.get()
    }

    /// Type index (`OBJECT_TYPE.Index`).
    #[inline]
    pub(crate) fn index(&self) -> u8 {
        // SAFETY: `self` points to a live `OBJECT_TYPE`; `Index` is immutable.
        unsafe { (*self.raw_ptr()).Index }
    }

    /// Whether this type was created dynamically by a driver (`ObCreateObjectType`)
    /// rather than being one of NK's static built-in `TYPES`.
    #[inline]
    pub(crate) fn is_driver_type(&self) -> bool {
        usize::from(self.index()) >= usize::from(FIRST_TYPE_INDEX) + TYPES.len()
    }

    /// Select the SEH [`Guard`] for invoking `proc` on this `ObjectType`:
    /// - Driver-created types or procedures whose address lies outside
    ///   `ntoskrnl.exe` use `external_guard` (establishing an SEH frame and
    ///   disarming SMAP/PAN).
    /// - Built-in NK types whose procedure lies inside `ntoskrnl.exe` use
    ///   [`Guard::Builtin`] (keeping SMAP/PAN armed).
    #[inline]
    pub(crate) fn procedure_guard<'a, F: DriverSig>(
        &self,
        proc: DriverFn<F>,
        external_guard: &'a Guard,
    ) -> &'a Guard {
        if self.is_driver_type()
            || proc
                .addr()
                .is_some_and(|addr| crate::loader::is_external_address(addr as u64))
        {
            external_guard
        } else {
            &Guard::Builtin
        }
    }

    /// Delete procedure (`OBJECT_TYPE.TypeInfo.DeleteProcedure`).
    #[inline]
    fn delete_procedure(&self) -> DriverFn<OB_DELETE_METHOD> {
        // SAFETY: `self` points to a live `OBJECT_TYPE`.
        unsafe { (*self.raw_ptr()).TypeInfo.DeleteProcedure }
    }

    /// The same type, for which the generic rights mean what `mapping`
    /// says and the rights in `valid` are the ones a handle may carry.
    /// Both are Windows 10's for the type of the same name
    /// (`type_rights_test` holds the table); the valid mask is not the
    /// mapping's "all", which for many types leaves `SYNCHRONIZE` out.
    const fn rights(mut self, mapping: GENERIC_MAPPING, valid: u32) -> Self {
        self.0.get_mut().TypeInfo.ValidAccessMask = valid;
        self.0.get_mut().TypeInfo.GenericMapping = mapping;
        self
    }

    /// The same type, with the rest of what Windows 10 makes the type of
    /// the same name from (`type_rights_test` holds the table): the
    /// attributes a handle to one of its objects may not have, the flags
    /// that say whether one always has a security descriptor and whether
    /// the handles each process has are counted, the pool one comes
    /// from, and what one is charged (paged, nonpaged).
    const fn built(
        mut self,
        invalid_attributes: u32,
        flags: u16,
        pool: i32,
        charges: [u32; 2],
    ) -> Self {
        let info = &mut self.0.get_mut().TypeInfo;
        info.InvalidAttributes = invalid_attributes;
        info.ObjectTypeFlags = flags;
        info.PoolType = pool;
        info.DefaultPagedPoolCharge = charges[0];
        info.DefaultNonPagedPoolCharge = charges[1];
        self
    }

    /// A copy of what the type is made from. A driver may write to the
    /// initializer of a type it made, so it is read through the pointer
    /// and never borrowed.
    pub(crate) fn initializer(&self) -> OBJECT_TYPE_INITIALIZER {
        let info = self
            .raw_ptr()
            .wrapping_byte_add(core::mem::offset_of!(OBJECT_TYPE, TypeInfo))
            .cast::<OBJECT_TYPE_INITIALIZER>();
        // SAFETY: `self` is a live `OBJECT_TYPE`; its initializer is plain
        // numbers and procedure addresses.
        unsafe { info.read() }
    }

    /// Where the type keeps what the generic rights stand for.
    pub(crate) const fn generic_mapping(&'static self) -> *const GENERIC_MAPPING {
        // SAFETY: `self` is a `'static` `ObjectType` whose `GenericMapping` is at a fixed offset.
        unsafe { &raw const (*self.0.get()).TypeInfo.GenericMapping }
    }

    /// Copy of the type's [`GENERIC_MAPPING`] read via raw pointer, avoiding
    /// `&'static GENERIC_MAPPING` references into driver-writable `OBJECT_TYPE`
    /// storage.
    pub(crate) fn generic_mapping_copy(&self) -> GENERIC_MAPPING {
        self.initializer().GenericMapping
    }

    /// What the type does when a handle to one of its objects opens.
    pub(crate) fn open_procedure(&self) -> DriverFn<OB_OPEN_METHOD> {
        // SAFETY: `self` points to a live `OBJECT_TYPE`; field read via raw ptr.
        unsafe { (*self.raw_ptr()).TypeInfo.OpenProcedure }
    }

    /// What the type does when a handle to one of its objects closes.
    pub(crate) fn close_procedure(&self) -> DriverFn<OB_CLOSE_METHOD> {
        // SAFETY: `self` points to a live `OBJECT_TYPE`; field read via raw ptr.
        unsafe { (*self.raw_ptr()).TypeInfo.CloseProcedure }
    }

    /// What the type does to parse a name below an object of this type.
    pub(crate) fn parse_procedure(&self) -> DriverFn<OB_PARSE_METHOD> {
        // SAFETY: `self` points to a live `OBJECT_TYPE`; field read via raw ptr.
        unsafe { (*self.raw_ptr()).TypeInfo.ParseProcedure }
    }

    /// What the type does for security descriptor operations.
    pub(crate) fn security_procedure(&self) -> DriverFn<OB_SECURITY_METHOD> {
        // SAFETY: `self` points to a live `OBJECT_TYPE`; field read via raw ptr.
        unsafe { (*self.raw_ptr()).TypeInfo.SecurityProcedure }
    }

    /// What the type does when queried for an object's name.
    pub(crate) fn query_name_procedure(&self) -> DriverFn<OB_QUERYNAME_METHOD> {
        // SAFETY: `self` points to a live `OBJECT_TYPE`; field read via raw ptr.
        unsafe { (*self.raw_ptr()).TypeInfo.QueryNameProcedure }
    }

    /// What the type does to decide whether a handle may be closed.
    pub(crate) fn okay_to_close_procedure(&self) -> DriverFn<OB_OKAYTOCLOSE_METHOD> {
        // SAFETY: `self` points to a live `OBJECT_TYPE`; field read via raw ptr.
        unsafe { (*self.raw_ptr()).TypeInfo.OkayToCloseProcedure }
    }

    /// `access` with its generic rights replaced by the rights they
    /// stand for in this type.
    pub(crate) fn map_generic(&self, access: u32) -> u32 {
        let mapping = self.generic_mapping_copy();
        nk_security::access::map_generic(
            access,
            &nk_security::access::GenericMapping {
                read: mapping.GenericRead,
                write: mapping.GenericWrite,
                execute: mapping.GenericExecute,
                all: mapping.GenericAll,
            },
        )
    }

    /// `access` mapped via [`Self::map_generic`] with `MAXIMUM_ALLOWED`
    /// expanded to this type's `GenericAll` (for `KernelMode` or objects
    /// without a security descriptor).
    pub(crate) fn resolve_access(&self, access: u32) -> u32 {
        let mapped = self.map_generic(access);
        if mapped & nk_security::access::MAXIMUM_ALLOWED != 0 {
            (mapped & !nk_security::access::MAXIMUM_ALLOWED) | self.generic_all()
        } else {
            mapped
        }
    }

    /// The access a new handle to an object of this type carries when
    /// it was asked for, and has been allowed, `access`: the generic
    /// rights as what they stand for ([`Self::resolve_access`]), and of
    /// those only the rights the type has (its `ValidAccessMask`) and
    /// `ACCESS_SYSTEM_SECURITY`, which a handle of any type may carry.
    /// Windows makes the handle without the rest and says nothing.
    pub(crate) fn handle_access(&self, access: u32) -> u32 {
        self.resolve_access(access)
            & (self.initializer().ValidAccessMask | nk_security::access::ACCESS_SYSTEM_SECURITY)
    }

    /// This type's `GenericAll` access mask.
    pub(crate) fn generic_all(&self) -> u32 {
        self.generic_mapping_copy().GenericAll
    }
}

/// Subsystem-owned lifecycle callbacks registered onto a static [`ObjectType`]
/// during early boot (before any objects of that type are allocated).
#[derive(Default, Clone, Copy)]
pub(crate) struct TypeProcedures {
    pub open: Option<OB_OPEN_METHOD>,
    pub close: Option<OB_CLOSE_METHOD>,
    pub delete: Option<OB_DELETE_METHOD>,
    pub parse: Option<OB_PARSE_METHOD>,
    pub security: Option<OB_SECURITY_METHOD>,
    pub query_name: Option<OB_QUERYNAME_METHOD>,
    pub okay_to_close: Option<OB_OKAYTOCLOSE_METHOD>,
    /// Optional prefix bytes reserved in front of `OBJECT_HEADER` (e.g.
    /// `ps::silo::CONTEXT_RECORD`). Must be a multiple of pool alignment.
    pub own_front: usize,
    /// Whether this type's body is NK-owned and drivers must be refused from
    /// allocating it via `ObCreateObject` (set automatically by
    /// [`Kind::register`], or explicitly for NK-owned non-`SafeBody` types
    /// such as `PROCESS_TYPE` and `THREAD_TYPE`).
    pub nk_private: bool,
    /// Whether this type's delete procedure is strictly `DISPATCH_LEVEL`-safe.
    /// Safe by default (`false`): any type with a delete procedure defers final
    /// deletion to a `PASSIVE_LEVEL` worker when the last reference drops above
    /// `PASSIVE_LEVEL` unless this flag is set.
    pub delete_at_dispatch: bool,
}

/// NK-private per-static-type metadata stored out-of-band from the driver-visible
/// `OBJECT_TYPE` struct, indexed by `Index - FIRST_TYPE_INDEX`.
#[derive(Clone, Copy)]
struct TypeMeta {
    own_front: usize,
    nk_private: bool,
    safe_body: bool,
    delete_at_dispatch: bool,
}

/// Number of static built-in `ObjectType` descriptors in [`TYPES`].
const STATIC_TYPE_COUNT: usize = TYPES.len();

/// Unified NK-private metadata table for every static built-in [`ObjectType`].
static TYPE_META: [nk_kcore::BootOnce<TypeMeta>; STATIC_TYPE_COUNT] =
    [const { nk_kcore::BootOnce::new() }; STATIC_TYPE_COUNT];

const _: () = assert!(TYPE_META.len() == TYPES.len());

impl ObjectType {
    /// Validate a driver-supplied `POBJECT_TYPE` address against NK's static
    /// [`TYPES`] and dynamic [`MADE`] tables by address equality, without
    /// dereferencing an untrusted pointer.
    pub(crate) fn from_driver_addr(addr: usize) -> Option<&'static ObjectType> {
        if addr == 0 {
            return None;
        }
        for &ty in &TYPES {
            if core::ptr::from_ref(ty).addr() == addr {
                return Some(ty);
            }
        }
        for slot in &MADE {
            let p = slot.load(Ordering::Acquire);
            if !p.is_null() && p.addr() == addr {
                // SAFETY: `MADE` entries are published permanently for the kernel's lifetime.
                return Some(unsafe { &*p });
            }
        }
        None
    }

    fn meta(&self) -> Option<TypeMeta> {
        let idx = self.index().wrapping_sub(FIRST_TYPE_INDEX) as usize;
        TYPE_META.get(idx).and_then(|slot| slot.try_get().copied())
    }

    fn init_meta(&self, meta: TypeMeta) {
        let idx = self.index().wrapping_sub(FIRST_TYPE_INDEX) as usize;
        if let Some(slot) = TYPE_META.get(idx) {
            assert!(
                slot.try_init(meta).is_ok(),
                "ObjectType metadata registered twice for type index {}",
                self.index()
            );
        }
    }

    /// Whether this `ObjectType` owns an NK-private layout that `ObCreateObject`
    /// must refuse for foreign drivers.
    pub(crate) fn is_nk_private(&self) -> bool {
        self.meta().is_some_and(|m| m.nk_private)
    }

    /// Whether this `ObjectType` was registered as a [`SafeBody`] via
    /// [`Kind::register`] or [`Kind::register_plain`] and must therefore be
    /// constructed exclusively through [`create_in_place`] /
    /// [`create_named_in_place`] (never raw [`create`] / [`create_named`]).
    pub(crate) fn is_safe_body(&self) -> bool {
        self.meta().is_some_and(|m| m.safe_body)
    }

    /// Install procedure pointers into `OBJECT_TYPE_INITIALIZER` without
    /// touching `TYPE_META` (caller has already called `init_meta`).
    ///
    /// # Safety
    /// Must be called once during single-threaded early boot before any
    /// concurrent object creation or lookup on this type.
    unsafe fn install_procedures(&self, procs: TypeProcedures) {
        let ti = self
            .0
            .get()
            .wrapping_byte_add(core::mem::offset_of!(OBJECT_TYPE, TypeInfo))
            .cast::<OBJECT_TYPE_INITIALIZER>();
        if let Some(open) = procs.open {
            // SAFETY: single-threaded early boot before any concurrent access to `self.0`.
            unsafe { (*ti).OpenProcedure = DriverFn::some(open) };
        }
        if let Some(close) = procs.close {
            // SAFETY: single-threaded early boot before any concurrent access to `self.0`.
            unsafe { (*ti).CloseProcedure = DriverFn::some(close) };
        }
        if let Some(delete) = procs.delete {
            // SAFETY: single-threaded early boot before any concurrent access to `self.0`.
            unsafe { (*ti).DeleteProcedure = DriverFn::some(delete) };
        }
        if let Some(parse) = procs.parse {
            // SAFETY: single-threaded early boot before any concurrent access to `self.0`.
            unsafe { (*ti).ParseProcedure = DriverFn::some(parse) };
        }
        if let Some(security) = procs.security {
            // SAFETY: single-threaded early boot before any concurrent access to `self.0`.
            unsafe { (*ti).SecurityProcedure = DriverFn::some(security) };
        }
        if let Some(query_name) = procs.query_name {
            // SAFETY: single-threaded early boot before any concurrent access to `self.0`.
            unsafe { (*ti).QueryNameProcedure = DriverFn::some(query_name) };
        }
        if let Some(okay) = procs.okay_to_close {
            // SAFETY: single-threaded early boot before any concurrent access to `self.0`.
            unsafe { (*ti).OkayToCloseProcedure = DriverFn::some(okay) };
        }
    }

    /// Register subsystem-owned procedures on this static `ObjectType` during
    /// single-threaded early boot, keeping `kernel/ob` decoupled from upper
    /// subsystems while preserving fixed exported `.data` `POBJECT_TYPE` globals.
    ///
    /// # Safety
    /// Must be called once during single-threaded early boot before any
    /// concurrent object creation or lookup on this type.
    pub(crate) unsafe fn register_procedures(&self, procs: TypeProcedures) {
        self.init_meta(TypeMeta {
            own_front: procs.own_front,
            nk_private: procs.nk_private,
            safe_body: false,
            delete_at_dispatch: procs.delete_at_dispatch,
        });
        // SAFETY: per caller contract.
        unsafe { self.install_procedures(procs) };
    }

    /// How many bytes of NK's own an object of this type carries at
    /// the very front of its block, before any header: registered via
    /// [`TypeProcedures::own_front`]. A multiple of the pool's alignment,
    /// so the header after it stays aligned.
    fn own_front(&self) -> usize {
        self.meta().map_or(0, |m| m.own_front)
    }

    /// Whether the type's delete procedure must run at `PASSIVE_LEVEL`.
    ///
    /// Safe by default: any type with a `DeleteProcedure` defers final deletion
    /// to a `PASSIVE_LEVEL` worker when the last reference drops above
    /// `PASSIVE_LEVEL`, unless its early-boot registration explicitly set
    /// [`TypeProcedures::delete_at_dispatch`].
    fn deletes_at_passive(&self) -> bool {
        if self.delete_procedure().is_none() {
            return false;
        }
        !self.meta().is_some_and(|m| m.delete_at_dispatch)
    }

    /// The type's name.
    pub(crate) fn name(&self) -> &'static [u16] {
        // SAFETY: `self` points to a live `OBJECT_TYPE`; `Name` is immutable after construction.
        let name = unsafe { (*self.raw_ptr()).Name };
        #[expect(
            clippy::disallowed_methods,
            reason = "ObjectType.Name was constructed from an immutable static u16 slice"
        )]
        // SAFETY: `new` made the counted string from an immutable static `u16` slice.
        unsafe {
            core::slice::from_raw_parts(name.Buffer, usize::from(name.Length) / 2)
        }
    }
}

static EVENT_NAME: [u16; 5] = wide(b"Event");
static THREAD_NAME: [u16; 6] = wide(b"Thread");
static DEVICE_NAME: [u16; 6] = wide(b"Device");
static KEY_NAME: [u16; 3] = wide(b"Key");
static PROCESS_NAME: [u16; 7] = wide(b"Process");
static TOKEN_NAME: [u16; 5] = wide(b"Token");
static DIRECTORY_NAME: [u16; 9] = wide(b"Directory");
static SYMBOLIC_LINK_NAME: [u16; 12] = wide(b"SymbolicLink");
static DRIVER_NAME: [u16; 6] = wide(b"Driver");
static FILE_NAME: [u16; 4] = wide(b"File");
static JOB_NAME: [u16; 3] = wide(b"Job");
static CALLBACK_NAME: [u16; 8] = wide(b"Callback");
static SECTION_NAME: [u16; 7] = wide(b"Section");
static IO_COMPLETION_NAME: [u16; 12] = wide(b"IoCompletion");
static WAIT_COMPLETION_PACKET_NAME: [u16; 20] = wide(b"WaitCompletionPacket");
static TIMER_NAME: [u16; 7] = wide(b"IRTimer");
static WORKER_FACTORY_NAME: [u16; 15] = wide(b"TpWorkerFactory");
static MUTANT_NAME: [u16; 6] = wide(b"Mutant");
static SEMAPHORE_NAME: [u16; 9] = wide(b"Semaphore");
static ALPC_PORT_NAME: [u16; 9] = wide(b"ALPC Port");
static SESSION_NAME: [u16; 7] = wide(b"Session");
static SILO_CONTEXT_PAGED_NAME: [u16; 18] = wide(b"PsSiloContextPaged");
static SILO_CONTEXT_NONPAGED_NAME: [u16; 21] = wide(b"PsSiloContextNonPaged");
static WINDOW_STATION_NAME: [u16; 13] = wide(b"WindowStation");
static DESKTOP_NAME: [u16; 7] = wide(b"Desktop");
static COMPOSITION_NAME: [u16; 11] = wide(b"Composition");
static RAW_INPUT_MANAGER_NAME: [u16; 15] = wide(b"RawInputManager");
static CORE_MESSAGING_NAME: [u16; 13] = wide(b"CoreMessaging");
static ACTIVATION_NAME: [u16; 16] = wide(b"ActivationObject");
static RESERVE_OBJECT_NAME: [u16; 14] = wide(b"UserApcReserve");
static PARTITION_NAME: [u16; 9] = wide(b"Partition");
static WMI_GUID_NAME: [u16; 7] = wide(b"WmiGuid");
static TM_NAME: [u16; 4] = wide(b"TmTm");
static RM_NAME: [u16; 4] = wide(b"TmRm");
static EN_NAME: [u16; 4] = wide(b"TmEn");
static TX_NAME: [u16; 4] = wide(b"TmTx");
static ETW_REG_NAME: [u16; 15] = wide(b"EtwRegistration");
static ETW_CONSUMER_NAME: [u16; 11] = wide(b"EtwConsumer");

/// Events (`KEVENT`): a temporary named event loses its name when its
/// last handle closes. The generic rights are Windows'
/// `ExpEventMapping`.
pub(crate) static EVENT_TYPE: ObjectType = ObjectType::new(FIRST_TYPE_INDEX, &EVENT_NAME, None)
    .rights(
        GENERIC_MAPPING {
            GenericRead: 0x0002_0001,
            GenericWrite: 0x0002_0002,
            GenericExecute: 0x0012_0000,
            GenericAll: 0x001F_0003,
        },
        0x001F_0003,
    )
    .built(0x100, 0, 512, [0, 112]);
/// Threads (`ETHREAD`). Generic rights from `PspThreadMapping`.
pub(crate) static THREAD_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 1, &THREAD_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0048,
                GenericWrite: 0x0002_0437,
                GenericExecute: 0x0012_1800,
                GenericAll: 0x001F_FFFF,
            },
            0x001F_FFFF,
        )
        .built(0x0B0, SECURITY_REQUIRED, 512, [0, 2288]);
/// Devices (`DEVICE_OBJECT`).
pub(crate) static DEVICE_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 2, &DEVICE_NAME, None)
        .rights(nk_ntabi::io::FILE_GENERIC_MAPPING, 0x001F_01FF)
        .built(0x100, 0, 512, [0, 424]);
/// Registry keys: an open key's object names the key (`cm`).
pub(crate) static KEY_TYPE: ObjectType = ObjectType::new(FIRST_TYPE_INDEX + 3, &KEY_NAME, None)
    .rights(
        GENERIC_MAPPING {
            GenericRead: 0x0002_0019,
            GenericWrite: 0x0002_0006,
            GenericExecute: 0x0002_0039,
            GenericAll: 0x000F_003F,
        },
        0x001F_003F,
    )
    .built(0x030, SECURITY_REQUIRED, 1, [192, 0]);

/// Processes (`EPROCESS`). Generic rights from `PspProcessMapping`.
pub(crate) static PROCESS_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 4, &PROCESS_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0410,
                GenericWrite: 0x0002_0BEA,
                GenericExecute: 0x0012_1001,
                GenericAll: 0x001F_FFFF,
            },
            0x001F_FFFF,
        )
        .built(0x0B0, SECURITY_REQUIRED, 512, [4096, 2712]);

/// Access tokens: the body is NK's own (`se::token`). Generic rights from
/// `SepTokenMapping`.
pub(crate) static TOKEN_TYPE: ObjectType = ObjectType::new(FIRST_TYPE_INDEX + 5, &TOKEN_NAME, None)
    .rights(
        GENERIC_MAPPING {
            GenericRead: 0x0002_001A,
            GenericWrite: 0x0002_01E0,
            GenericExecute: 0x0002_0005,
            GenericAll: 0x000F_01FF,
        },
        0x001F_01FF,
    )
    .built(0x100, SECURITY_REQUIRED, 1, [88, 0]);

/// Directories of the namespace (`OBJECT_DIRECTORY`): what is in one
/// is the namespace's to know (`ob`), which hears of a handle closing
/// (a temporary directory then loses its name) and of the last
/// reference going. The generic rights are the pinned kernel's
/// `ObpDirectoryMapping`.
pub(crate) static DIRECTORY_TYPE: ObjectType = ObjectType::new(
    FIRST_TYPE_INDEX + 6,
    &DIRECTORY_NAME,
    Some(super::directory_deleted),
)
.rights(
    GENERIC_MAPPING {
        GenericRead: 0x0002_0003,
        GenericWrite: 0x0002_000C,
        GenericExecute: 0x0002_0003,
        GenericAll: 0x000F_000F,
    },
    0x000F_000F,
)
.built(0x100, SECURITY_REQUIRED, 1, [88, 344]);
/// Symbolic links (`OBJECT_SYMBOLIC_LINK`). Generic rights from
/// `ObpSymbolicLinkMapping`.
pub(crate) static SYMBOLIC_LINK_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 7, &SYMBOLIC_LINK_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0002_0000,
                GenericExecute: 0x0002_0001,
                GenericAll: 0x000F_0001,
            },
            0x000F_FFFF,
        )
        .built(0x100, 0, 1, [88, 40]);
/// Drivers (`DRIVER_OBJECT`).
pub(crate) static DRIVER_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 8, &DRIVER_NAME, None)
        .rights(nk_ntabi::io::FILE_GENERIC_MAPPING, 0x001F_01FF)
        .built(0x100, 0, 512, [0, 424]);

/// Open files (`FILE_OBJECT`): the last handle closing sends the
/// driver a cleanup request, the last reference going a close request
/// (`io::file`).
pub(crate) static FILE_TYPE: ObjectType = ObjectType::new(FIRST_TYPE_INDEX + 9, &FILE_NAME, None)
    .rights(nk_ntabi::io::FILE_GENERIC_MAPPING, 0x001F_01FF)
    .built(0x130, MAINTAIN_HANDLE_COUNT, 512, [1024, 384]);

/// Body of a `DIRECTORY_TYPE` object (`OBJECT_DIRECTORY_SIZE` bytes).
#[repr(C)]
pub(crate) struct DirectoryBody([u8; nk_ntabi::ob::OBJECT_DIRECTORY_SIZE]);

impl DirectoryBody {
    /// Construct a zeroed directory body.
    pub(crate) const fn zeroed() -> Self {
        Self([0; nk_ntabi::ob::OBJECT_DIRECTORY_SIZE])
    }
}

// SAFETY: `DIRECTORY_TYPE` bodies are allocated via `create_in_place` as `DirectoryBody`.
unsafe impl TypedBody for DirectoryBody {
    const TYPE: &'static ObjectType = &DIRECTORY_TYPE;
}

// SAFETY: `DirectoryBody` is NK-private; namespace entries live in `NAMESPACE`,
// so the body bytes are immutable after allocation.
unsafe impl SafeBody for DirectoryBody {}

crate::define_right!(DirectoryBody =>
    pub(crate) struct DirectoryQuery = 0x0001;
    /// `DELETE`, which ends a private namespace.
    pub(crate) struct DirectoryDelete = 0x0001_0000;
);

// SAFETY: `SYMBOLIC_LINK_TYPE` bodies are `nk_ntabi::ob::OBJECT_SYMBOLIC_LINK` (F-kind: never `SafeBody`).
unsafe impl TypedBody for nk_ntabi::ob::OBJECT_SYMBOLIC_LINK {
    const TYPE: &'static ObjectType = &SYMBOLIC_LINK_TYPE;
}

crate::define_right!(nk_ntabi::ob::OBJECT_SYMBOLIC_LINK =>
    pub(crate) struct SymbolicLinkQuery = 0x0001;
);

/// Body of a `PARTITION_TYPE` memory-partition object (16 bytes).
#[repr(C)]
pub(crate) struct PartitionBody([u8; 16]);

impl PartitionBody {
    /// Construct a zeroed memory-partition body.
    pub(crate) const fn zeroed() -> Self {
        Self([0; 16])
    }
}

// SAFETY: `PARTITION_TYPE` bodies are allocated via `create_in_place` as `PartitionBody`.
unsafe impl TypedBody for PartitionBody {
    const TYPE: &'static ObjectType = &PARTITION_TYPE;
}

// SAFETY: `PartitionBody` is NK-private and its bytes are immutable after allocation.
unsafe impl SafeBody for PartitionBody {}

crate::define_right!(PartitionBody =>
    pub(crate) struct PartitionQueryAccess = 0x0001;
    pub(crate) struct PartitionModifyAccess = 0x0002;
);

// SAFETY: `DEVICE_TYPE` bodies are `nk_ntabi::io::DEVICE_OBJECT` (F-kind: driver-visible, never `SafeBody`).
unsafe impl TypedBody for nk_ntabi::io::DEVICE_OBJECT {
    const TYPE: &'static ObjectType = &DEVICE_TYPE;
}

// SAFETY: `DRIVER_TYPE` bodies are `nk_ntabi::io::DRIVER_OBJECT` (F-kind: driver-visible, never `SafeBody`).
unsafe impl TypedBody for nk_ntabi::io::DRIVER_OBJECT {
    const TYPE: &'static ObjectType = &DRIVER_TYPE;
}

// SAFETY: `FILE_TYPE` bodies are `nk_ntabi::io::FILE_OBJECT` (F-kind: driver-visible, never `SafeBody`).
unsafe impl TypedBody for nk_ntabi::io::FILE_OBJECT {
    const TYPE: &'static ObjectType = &FILE_TYPE;
}

/// [`IoGetFileObjectGenericMapping`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetfileobjectgenericmapping):
/// what the generic rights stand for in a file. The answer points into
/// the file type itself, at the mapping an open's desired access is
/// mapped with, so a file system that checks access against it and the
/// I/O manager cannot disagree. It is never written.
#[allow(non_snake_case)]
pub(crate) extern "C" fn IoGetFileObjectGenericMapping() -> *const GENERIC_MAPPING {
    FILE_TYPE.generic_mapping()
}

/// Silo contexts (`ps::silo`): what a driver keeps per silo. Windows
/// has one type for contexts made from paged pool and one for the
/// rest; a context's routine is called when its last reference goes.
pub(crate) static SILO_CONTEXT_PAGED_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 10, &SILO_CONTEXT_PAGED_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0000,
                GenericWrite: 0x0002_0000,
                GenericExecute: 0x0002_0000,
                GenericAll: 0x000F_0000,
            },
            0x001F_0000,
        )
        .built(0x000, 0, 1, [88, 0]);
pub(crate) static SILO_CONTEXT_NONPAGED_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 11, &SILO_CONTEXT_NONPAGED_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0000,
                GenericWrite: 0x0002_0000,
                GenericExecute: 0x0002_0000,
                GenericAll: 0x000F_0000,
            },
            0x001F_0000,
        )
        .built(0x000, 0, 512, [0, 88]);

/// Jobs (`EJOB`, `kernel/ps/job.rs`): generic rights matching Windows'
/// `PspJobMapping`.
pub(crate) static JOB_TYPE: ObjectType = ObjectType::new(FIRST_TYPE_INDEX + 12, &JOB_NAME, None)
    .rights(
        GENERIC_MAPPING {
            GenericRead: 0x0002_0004,
            GenericWrite: 0x0002_000B,
            GenericExecute: 0x0012_0000,
            GenericAll: 0x001F_003F,
        },
        0x001F_003F,
    )
    .built(0x000, SECURITY_REQUIRED, 512, [0, 1688]);

/// Callback objects (`ex::callback`): a list of the routines drivers
/// registered. A registration holds a reference, so an object that is
/// deleted has none left.
pub(crate) static CALLBACK_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 13, &CALLBACK_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0000,
                GenericWrite: 0x0002_0001,
                GenericExecute: 0x0012_0000,
                GenericAll: 0x001F_0001,
            },
            0x001F_0001,
        )
        .built(0x100, 0, 512, [0, 88]);

/// Sections (`mm::section`): a file's data as the memory manager maps
/// it. The last reference going drops the control area's count of
/// sections. Generic rights from `MiSectionMapping`.
pub(crate) static SECTION_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 14, &SECTION_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0005,
                GenericWrite: 0x0002_0002,
                GenericExecute: 0x0002_0008,
                GenericAll: 0x000F_001F,
            },
            0x001F_001F,
        )
        .built(0x100, 0, 1, [152, 0]);

/// I/O completion ports (`io::completion`).
pub(crate) static IO_COMPLETION_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 15, &IO_COMPLETION_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0002_0002,
                GenericExecute: 0x0012_0000,
                GenericAll: 0x001F_0003,
            },
            0x001F_0003,
        )
        .built(0x110, 0, 512, [0, 168]);

/// Wait completion packets (`ex::tp`).
pub(crate) static WAIT_COMPLETION_PACKET_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 16, &WAIT_COMPLETION_PACKET_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0002_0001,
                GenericExecute: 0x0002_0001,
                GenericAll: 0x000F_0001,
            },
            0x001F_0001,
        )
        .built(0x110, 0, 512, [0, 200]);

/// User-mode Timer2 objects (`ex::tp` over `KTIMER2`).
pub(crate) static TIMER_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 17, &TIMER_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0002_0002,
                GenericExecute: 0x0012_0000,
                GenericAll: 0x001F_0003,
            },
            0x001F_0003,
        )
        .built(0x100, 0, 512, [0, 256]);

/// Threadpool worker factories (`ex::tp`).
pub(crate) static WORKER_FACTORY_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 18, &WORKER_FACTORY_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0008,
                GenericWrite: 0x0002_0004,
                GenericExecute: 0x0002_0003,
                GenericAll: 0x000F_00FF,
            },
            0x000F_00FF,
        )
        .built(0x100, 0, 512, [0, 664]);

/// Mutants (`KMUTANT`): `ExpMutantMapping` generic rights.
pub(crate) static MUTANT_TYPE: ObjectType = ObjectType::new(
    FIRST_TYPE_INDEX + 19,
    &MUTANT_NAME,
    Some(crate::kcore::mutex::delete_mutant),
)
.rights(
    GENERIC_MAPPING {
        GenericRead: 0x0002_0001,
        GenericWrite: 0x0002_0000,
        GenericExecute: 0x0012_0000,
        GenericAll: 0x001F_0001,
    },
    0x001F_0001,
)
.built(0x100, 0, 512, [0, 144]);

/// Semaphores (`KSEMAPHORE`): `ExpSemaphoreMapping` generic rights.
pub(crate) static SEMAPHORE_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 20, &SEMAPHORE_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0002_0002,
                GenericExecute: 0x0012_0000,
                GenericAll: 0x001F_0003,
            },
            0x001F_0003,
        )
        .built(0x100, 0, 512, [0, 120]);

// SAFETY: `EVENT_TYPE` bodies are `nk_ntabi::ke::KEVENT` (F-kind: driver-visible, never `SafeBody`).
unsafe impl TypedBody for nk_ntabi::ke::KEVENT {
    const TYPE: &'static ObjectType = &EVENT_TYPE;
}

crate::define_right!(nk_ntabi::ke::KEVENT =>
    pub(crate) struct EventQueryState = 0x0001;
    pub(crate) struct EventModifyState = 0x0002;
);

// SAFETY: `MUTANT_TYPE` bodies are `nk_ntabi::ke::KMUTANT` (F-kind: driver-visible, never `SafeBody`).
unsafe impl TypedBody for nk_ntabi::ke::KMUTANT {
    const TYPE: &'static ObjectType = &MUTANT_TYPE;
}

crate::define_right!(nk_ntabi::ke::KMUTANT =>
    pub(crate) struct MutantQueryState = 0x0001;
);

// SAFETY: `SEMAPHORE_TYPE` bodies are `nk_ntabi::ke::KSEMAPHORE` (F-kind: driver-visible, never `SafeBody`).
unsafe impl TypedBody for nk_ntabi::ke::KSEMAPHORE {
    const TYPE: &'static ObjectType = &SEMAPHORE_TYPE;
}

crate::define_right!(nk_ntabi::ke::KSEMAPHORE =>
    pub(crate) struct SemaphoreModifyState = 0x0002;
);

/// ALPC ports (`kernel/alpc`): `AlpcPortObjectType` generic rights.
pub(crate) static ALPC_PORT_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 21, &ALPC_PORT_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0001_0001,
                GenericExecute: 0x0000_0000,
                GenericAll: 0x001F_0001,
            },
            0x001F_0001,
        )
        .built(0x080, MAINTAIN_HANDLE_COUNT, 512, [0, 608]);

/// Session objects (`kernel/ps/session.rs`): `MmSessionObjectType` generic rights.
pub(crate) static SESSION_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 22, &SESSION_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0002_0002,
                GenericExecute: 0x0012_0001,
                GenericAll: 0x000F_0003,
            },
            0x001F_0003,
        )
        .built(0x000, SECURITY_REQUIRED, 512, [0, 128]);

/// Win32k WindowStation objects (`ExWindowStationObjectType`).
pub(crate) static WINDOW_STATION_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 23, &WINDOW_STATION_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0303,
                GenericWrite: 0x0002_001C,
                GenericExecute: 0x0002_0060,
                GenericAll: 0x000F_037F,
            },
            0x000F_037F,
        )
        .built(
            0x130,
            SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT,
            512,
            [0, 240],
        );

/// Win32k Desktop objects (`ExDesktopObjectType`).
pub(crate) static DESKTOP_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 24, &DESKTOP_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0041,
                GenericWrite: 0x0002_00BE,
                GenericExecute: 0x0002_0100,
                GenericAll: 0x000F_01FF,
            },
            0x000F_01FF,
        )
        .built(
            0x130,
            SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT,
            512,
            [0, 344],
        );

/// Win32k Composition objects (`ExCompositionObjectType`).
pub(crate) static COMPOSITION_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 25, &COMPOSITION_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0002_0002,
                GenericExecute: 0x0002_0000,
                GenericAll: 0x000F_0003,
            },
            0x000F_0003,
        )
        .built(
            0x130,
            SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT,
            512,
            [0, 24],
        );

/// Win32k RawInputManager objects (`ExRawInputManagerObjectType`).
pub(crate) static RAW_INPUT_MANAGER_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 26, &RAW_INPUT_MANAGER_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0002_0002,
                GenericExecute: 0x0002_0000,
                GenericAll: 0x000F_0003,
            },
            0x000F_0003,
        )
        .built(
            0x130,
            SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT,
            512,
            [0, 904],
        );

/// Win32k CoreMessaging objects (`ExCoreMessagingObjectType`).
pub(crate) static CORE_MESSAGING_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 27, &CORE_MESSAGING_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0000,
                GenericWrite: 0x0002_0000,
                GenericExecute: 0x0002_0000,
                GenericAll: 0x000F_0000,
            },
            0x000F_0000,
        )
        .built(
            0x130,
            SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT,
            512,
            [0, 104],
        );

/// Win32k ActivationObject objects (`ExActivationObjectType`).
pub(crate) static ACTIVATION_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 28, &ACTIVATION_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0002_0002,
                GenericExecute: 0x0002_0000,
                GenericAll: 0x000F_0003,
            },
            0x000F_0003,
        )
        .built(
            0x130,
            SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT,
            545,
            [96, 0],
        );

/// Reserve objects (`NtAllocateReserveObject`: UserApcReserve / IoCompletionReserve).
pub(crate) static RESERVE_OBJECT_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 29, &RESERVE_OBJECT_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0002_0002,
                GenericExecute: 0x0002_0000,
                GenericAll: 0x000F_0003,
            },
            0x000F_0003,
        )
        .built(0x0B0, 0, 512, [0, 184]);

/// Memory partition objects (`PsPartitionType`, imported by `dxgmms2.sys`).
pub(crate) static PARTITION_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 30, &PARTITION_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_0001,
                GenericWrite: 0x0002_0002,
                GenericExecute: 0x0012_0001,
                GenericAll: 0x001F_0003,
            },
            0x001F_0003,
        )
        .built(0x010, SECURITY_REQUIRED, 512, [0, 216]);

/// WMI data block objects returned by `IoWMIOpenBlock`.
pub(crate) static WMI_GUID_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 31, &WMI_GUID_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0000_0001,
                GenericWrite: 0x0000_0002,
                GenericExecute: 0x0000_0010,
                GenericAll: 0x0012_1FFF,
            },
            0x001F_1FFF,
        )
        .built(0x100, SECURITY_REQUIRED, 512, [0, 256]);

/// Kernel Transaction Manager (KTM) object types (`TmTm`, `TmRm`, `TmEn`, `TmTx`).
pub(crate) static TM_TYPE: ObjectType = ObjectType::new(FIRST_TYPE_INDEX + 32, &TM_NAME, None)
    .rights(
        GENERIC_MAPPING {
            GenericRead: 0x0002_0001,
            GenericWrite: 0x0002_001E,
            GenericExecute: 0x0002_0000,
            GenericAll: 0x000F_003F,
        },
        0x000F_003F,
    )
    .built(0x100, SECURITY_REQUIRED, 512, [0, 1048]);

pub(crate) static RM_TYPE: ObjectType = ObjectType::new(FIRST_TYPE_INDEX + 33, &RM_NAME, None)
    .rights(
        GENERIC_MAPPING {
            GenericRead: 0x0012_0001,
            GenericWrite: 0x0012_007E,
            GenericExecute: 0x0012_005C,
            GenericAll: 0x001F_007F,
        },
        0x001F_007F,
    )
    .built(
        0x100,
        SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT,
        512,
        [0, 128],
    );

pub(crate) static EN_TYPE: ObjectType = ObjectType::new(FIRST_TYPE_INDEX + 34, &EN_NAME, None)
    .rights(
        GENERIC_MAPPING {
            GenericRead: 0x0002_0001,
            GenericWrite: 0x0002_001E,
            GenericExecute: 0x0002_001C,
            GenericAll: 0x000F_001F,
        },
        0x000F_001F,
    )
    .built(0x100, SECURITY_REQUIRED, 512, [0, 112]);

pub(crate) static TX_TYPE: ObjectType = ObjectType::new(FIRST_TYPE_INDEX + 35, &TX_NAME, None)
    .rights(
        GENERIC_MAPPING {
            GenericRead: 0x0012_0001,
            GenericWrite: 0x0012_003E,
            GenericExecute: 0x0012_0018,
            GenericAll: 0x001F_007F,
        },
        0x001F_007F,
    )
    .built(0x100, SECURITY_REQUIRED, 512, [0, 816]);

/// User-mode ETW provider registrations (`\ObjectTypes\EtwRegistration`).
pub(crate) static ETW_REG_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 36, &ETW_REG_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_000D,
                GenericWrite: 0x0002_0062,
                GenericExecute: 0x0002_1E90,
                GenericAll: 0x0002_1EFF,
            },
            0x0000_0804,
        )
        .built(
            0x100,
            SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT,
            512,
            [0, 216],
        );

/// Real-time ETW consumer connections (`\ObjectTypes\EtwConsumer`).
pub(crate) static ETW_CONSUMER_TYPE: ObjectType =
    ObjectType::new(FIRST_TYPE_INDEX + 37, &ETW_CONSUMER_NAME, None)
        .rights(
            GENERIC_MAPPING {
                GenericRead: 0x0002_000D,
                GenericWrite: 0x0002_0062,
                GenericExecute: 0x0002_1E90,
                GenericAll: 0x0002_1EFF,
            },
            0x0000_0400,
        )
        .built(
            0x100,
            SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT,
            512,
            [0, 264],
        );

/// Every type, by index from `FIRST_TYPE_INDEX`.
static TYPES: [&ObjectType; 38] = [
    &EVENT_TYPE,
    &THREAD_TYPE,
    &DEVICE_TYPE,
    &KEY_TYPE,
    &PROCESS_TYPE,
    &TOKEN_TYPE,
    &DIRECTORY_TYPE,
    &SYMBOLIC_LINK_TYPE,
    &DRIVER_TYPE,
    &FILE_TYPE,
    &SILO_CONTEXT_PAGED_TYPE,
    &SILO_CONTEXT_NONPAGED_TYPE,
    &JOB_TYPE,
    &CALLBACK_TYPE,
    &SECTION_TYPE,
    &IO_COMPLETION_TYPE,
    &WAIT_COMPLETION_PACKET_TYPE,
    &TIMER_TYPE,
    &WORKER_FACTORY_TYPE,
    &MUTANT_TYPE,
    &SEMAPHORE_TYPE,
    &ALPC_PORT_TYPE,
    &SESSION_TYPE,
    &WINDOW_STATION_TYPE,
    &DESKTOP_TYPE,
    &COMPOSITION_TYPE,
    &RAW_INPUT_MANAGER_TYPE,
    &CORE_MESSAGING_TYPE,
    &ACTIVATION_TYPE,
    &RESERVE_OBJECT_TYPE,
    &PARTITION_TYPE,
    &WMI_GUID_TYPE,
    &TM_TYPE,
    &RM_TYPE,
    &EN_TYPE,
    &TX_TYPE,
    &ETW_REG_TYPE,
    &ETW_CONSUMER_TYPE,
];

/// How many types drivers may make: Windows' table of types holds 256
/// indices in all.
const DRIVER_TYPES: usize = 256 - TYPES.len() - FIRST_TYPE_INDEX as usize;

/// The types drivers have made, in order: index `FIRST_TYPE_INDEX +
/// TYPES.len() + n`. Never taken back, as on Windows; read without a
/// lock, from any context.
// ATOMIC(protocol(Lock-Free Publication and Claims)): dynamic driver object-type slots published permanently via CAS
static MADE: [AtomicPtr<ObjectType>; DRIVER_TYPES] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; DRIVER_TYPES];

/// Held while a type is made: no two types get one name or one index.
static MAKING: crate::kcore::spinlock::SpinLock<()> =
    crate::kcore::spinlock::SpinLock::new(crate::kcore::spinlock::Rank::TableLeaf, ());

/// The type a slot of [`MADE`] holds, if it holds one.
fn type_at_ptr(slot: &AtomicPtr<ObjectType>) -> Option<&'static ObjectType> {
    let ty = slot.load(Ordering::Acquire);
    // SAFETY: a type, once made, lives for ever.
    (!ty.is_null()).then(|| unsafe { &*ty })
}

/// Every type there is: NK's own, then those drivers have made, in the
/// order of their indices.
pub(crate) fn types() -> impl Iterator<Item = &'static ObjectType> {
    TYPES
        .iter()
        .copied()
        .chain(MADE.iter().map_while(type_at_ptr))
}

/// The type with index `index`, if there is one.
fn type_at(index: u8) -> Option<&'static ObjectType> {
    let at = usize::from(index.wrapping_sub(FIRST_TYPE_INDEX));
    if let Some(ty) = TYPES.get(at) {
        return Some(ty);
    }
    type_at_ptr(MADE.get(at - TYPES.len())?)
}

/// `ObCreateObjectType` (exported, not documented): make a type of
/// object named `name` from `initializer`, and give its address. As the
/// pinned kernel checks: a missing or empty name, or one of an odd
/// length, a missing initializer, one of the wrong length, with invalid
/// attributes Windows refuses or with flags it does not know, stops at a
/// breakpoint and then fails with `STATUS_INVALID_PARAMETER`; a name
/// with a backslash is `STATUS_OBJECT_NAME_INVALID`; a name a type has
/// already is `STATUS_OBJECT_NAME_COLLISION`.
///
/// Procedures registered on a driver-created type are dispatched through
/// `ke::seh::DriverCall`.
///
/// # Safety
/// `name` and `initializer` are null or readable as their structures;
/// `object_type` is writable.
pub(crate) unsafe extern "C" fn ObCreateObjectType(
    name: *const UNICODE_STRING,
    initializer: *const OBJECT_TYPE_INITIALIZER,
    _reserved: *mut c_void,
    object_type: *mut *const ObjectType,
) -> NTSTATUS {
    if name.is_null() || initializer.is_null() || object_type.is_null() {
        crate::arch::driver_breakpoint();
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees non-null `name` is a readable `UNICODE_STRING`.
    let wide = unsafe { crate::rtl::copy_unicode(name) };
    // SAFETY: caller guarantees non-null `initializer` is readable.
    let info = unsafe { initializer.read_unaligned() };
    // SAFETY: per the contract.
    let length = unsafe { (*name).Length };
    if length == 0
        || length % 2 != 0
        || info.InvalidAttributes & 0xFFFE_E00D != 0
        || usize::from(info.Length) != size_of::<OBJECT_TYPE_INITIALIZER>()
        || info.ObjectTypeFlags >> 8 >= 2
    {
        crate::arch::driver_breakpoint();
        return STATUS_INVALID_PARAMETER;
    }
    if wide.contains(&u16::from(b'\\')) {
        return STATUS_OBJECT_NAME_INVALID;
    }
    let mut chars = alloc::vec::Vec::new();
    if chars.try_reserve_exact(wide.len()).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    chars.extend_from_slice(&wide);
    // Pre-allocate the `ObjectType` slot fallibly outside `MAKING.lock()` so
    // OOM returns `STATUS_INSUFFICIENT_RESOURCES` instead of panicking under a spinlock.
    let mut ty_slot = alloc::vec::Vec::<ObjectType>::new();
    if ty_slot.try_reserve_exact(1).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let making = MAKING.lock();
    let taken = |ty: &ObjectType| nk_rtl::names_equal(ty.name(), chars.as_slice());
    let made = || MADE.iter().map_while(|ty| type_at_ptr(ty));
    if TYPES.iter().any(|ty| taken(ty)) || made().any(taken) {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    let slot = made().count();
    if slot == DRIVER_TYPES {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let Ok(offset) = u8::try_from(TYPES.len() + slot) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Some(index) = FIRST_TYPE_INDEX.checked_add(offset) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let chars: &'static [u16] = alloc::vec::Vec::leak(chars);
    let mut ty = ObjectType::new(index, chars, None);
    ty.0.get_mut().TypeInfo = info;
    ty_slot.push(ty);
    let ty: &'static ObjectType = &alloc::vec::Vec::leak(ty_slot)[0];
    MADE[slot].store(core::ptr::from_ref(ty).cast_mut(), Ordering::Release);
    drop(making);
    // SAFETY: per the contract.
    unsafe { object_type.write_unaligned(ty) };
    STATUS_SUCCESS
}

/// Per-boot object-header obfuscation and authentication cookies. Chosen once,
/// before the first object is made.
#[derive(Clone, Copy)]
struct Cookies {
    /// 8-bit cookie hiding type indices in `OBJECT_HEADER.TypeIndex`.
    type_cookie: u8,
    /// Full 64-bit per-boot CSPRNG cookie authenticating live `OBJECT_HEADER`
    /// blocks lock-free in [`verified_block_of_type`] without acquiring `POOL.lock()`.
    header_cookie: u64,
}

static COOKIES: nk_kcore::BootOnce<Cookies> = nk_kcore::BootOnce::new();

#[inline]
fn type_cookie() -> u8 {
    COOKIES.try_get().map_or(0, |c| c.type_cookie)
}

/// Compute the non-zero 32-bit authentication tag stored in
/// `OBJECT_HEADER.Reserved` for a live OB-allocated object at `header_addr`.
#[inline]
fn header_tag(header_addr: u64, type_idx: u8) -> u32 {
    let cookie = COOKIES.try_get().map_or(0, |c| c.header_cookie);
    let mix = cookie
        ^ header_addr.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (u64::from(type_idx).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "intentional 32-bit fold of 64-bit authentication mix"
    )]
    let folded = (mix ^ (mix >> 32)) as u32;
    folded | 1
}

/// Choose the cookie from `seed`, initialize the deferred-deletion DPC, and
/// register `ob`-owned static type metadata. Called once, before any object
/// exists.
pub(crate) fn init(seed: u64) {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "intentional low-byte extraction for 8-bit type obfuscation cookie"
    )]
    let type_cookie = (seed ^ (seed >> 8) ^ (seed >> 16)) as u8;
    COOKIES.init(Cookies {
        type_cookie,
        header_cookie: seed,
    });
    Kind::<DirectoryBody>::new().register_plain();
    Kind::<PartitionBody>::new().register_plain();
    MUTANT_TYPE.init_meta(TypeMeta {
        own_front: 0,
        nk_private: false,
        safe_body: false,
        delete_at_dispatch: true,
    });
    // SAFETY: static `DEFERRED_DPC` initialized once before any object is created.
    unsafe {
        crate::kcore::dpc::initialize(
            DEFERRED_DPC.0.get().cast(),
            Some(deferred_dpc_cb),
            core::ptr::null_mut(),
        );
    }
}

/// A variable a driver imports to name a type: it holds the type's address.
pub(crate) type TypeVariable = crate::export::Variable<&'static ObjectType>;

/// [`ExEventObjectType`](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/object-reference-tracing-with-tags):
/// what a driver passes to `ObReferenceObjectByHandle` to insist on an
/// event.
pub(crate) static ExEventObjectType: TypeVariable = TypeVariable::new(&EVENT_TYPE);
pub(crate) static TmTransactionManagerObjectType: TypeVariable = TypeVariable::new(&TM_TYPE);
pub(crate) static TmResourceManagerObjectType: TypeVariable = TypeVariable::new(&RM_TYPE);
pub(crate) static TmEnlistmentObjectType: TypeVariable = TypeVariable::new(&EN_TYPE);
pub(crate) static TmTransactionObjectType: TypeVariable = TypeVariable::new(&TX_TYPE);

/// [`PsThreadType`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandle):
/// what a driver passes to insist on a thread.
pub(crate) static PsThreadType: TypeVariable = TypeVariable::new(&THREAD_TYPE);

/// [`PsProcessType`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandle):
/// what a driver passes to insist on a process.
pub(crate) static PsProcessType: TypeVariable = TypeVariable::new(&PROCESS_TYPE);

/// `IoDeviceObjectType` (`wdm.h`): what a driver passes to insist on a
/// device.
pub(crate) static IoDeviceObjectType: TypeVariable = TypeVariable::new(&DEVICE_TYPE);

/// [`IoFileObjectType`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandle):
/// what a driver passes to insist on an open file.
pub(crate) static IoFileObjectType: TypeVariable = TypeVariable::new(&FILE_TYPE);

/// [`PsJobType`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetjobsilo):
/// what a driver passes to insist on a job. A file system asks for the
/// job behind a handle a requestor gave it, to find the job's silo;
/// with no jobs, every such handle names something else and is refused
/// as the wrong type.
pub(crate) static PsJobType: TypeVariable = TypeVariable::new(&JOB_TYPE);

/// `MmSectionObjectType`: what a driver passes to `ObReferenceObjectByHandle`
/// to insist on a section object.
pub(crate) static MmSectionObjectType: TypeVariable = TypeVariable::new(&SECTION_TYPE);

/// `ExSemaphoreObjectType`: semaphore dispatcher object type variable.
pub(crate) static ExSemaphoreObjectType: TypeVariable = TypeVariable::new(&SEMAPHORE_TYPE);

/// `LpcPortObjectType`: ALPC/LPC port object type variable.
pub(crate) static LpcPortObjectType: TypeVariable = TypeVariable::new(&ALPC_PORT_TYPE);

/// `ExWindowStationObjectType`: Win32k window station object type variable.
pub(crate) static ExWindowStationObjectType: TypeVariable = TypeVariable::new(&WINDOW_STATION_TYPE);

/// `ExDesktopObjectType`: Win32k desktop object type variable.
pub(crate) static ExDesktopObjectType: TypeVariable = TypeVariable::new(&DESKTOP_TYPE);

/// `ExCompositionObjectType`: Win32k composition object type variable.
pub(crate) static ExCompositionObjectType: TypeVariable = TypeVariable::new(&COMPOSITION_TYPE);

/// `ExRawInputManagerObjectType`: Win32k raw input manager object type variable.
pub(crate) static ExRawInputManagerObjectType: TypeVariable =
    TypeVariable::new(&RAW_INPUT_MANAGER_TYPE);

/// `ExCoreMessagingObjectType`: Win32k core messaging object type variable.
pub(crate) static ExCoreMessagingObjectType: TypeVariable = TypeVariable::new(&CORE_MESSAGING_TYPE);

/// `ExActivationObjectType`: Win32k activation object type variable.
pub(crate) static ExActivationObjectType: TypeVariable = TypeVariable::new(&ACTIVATION_TYPE);

/// `ExTimerObjectType`: timer object type variable.
pub(crate) static ExTimerObjectType: TypeVariable = TypeVariable::new(&TIMER_TYPE);

/// `PsPartitionType`: memory partition object type variable.
pub(crate) static PsPartitionType: TypeVariable = TypeVariable::new(&PARTITION_TYPE);

/// `IoDriverObjectType`: driver object type variable.
pub(crate) static IoDriverObjectType: TypeVariable = TypeVariable::new(&DRIVER_TYPE);

/// `SeTokenObjectType`: access token object type variable.
pub(crate) static SeTokenObjectType: TypeVariable = TypeVariable::new(&TOKEN_TYPE);

/// `ObCheckObjectAccess`: evaluate `access_state`'s remaining desired access
/// against `object`'s security descriptor using `SeAccessCheck`.
///
/// # Safety
/// `object` is a live OB object body; `access_state` points to a valid
/// `ACCESS_STATE`; `status_out` is writable.
pub(crate) unsafe extern "C" fn ObCheckObjectAccess(
    object: *mut c_void,
    access_state: *mut c_void,
    _type_mutex_locked: u8,
    access_mode: i8,
    status_out: *mut NTSTATUS,
) -> u8 {
    if object.is_null() || access_state.is_null() || status_out.is_null() {
        if !status_out.is_null() {
            // SAFETY: per the contract.
            unsafe { status_out.write(STATUS_INVALID_PARAMETER) };
        }
        return 0;
    }
    let body = object.cast::<u8>();
    let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
    // SAFETY: `body` is a live OB object.
    let ty = unsafe { type_of(body) };
    let rem_ptr = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            RemainingDesiredAccess
        ))
        .cast::<u32>();
    // SAFETY: `as_ptr` points to caller-owned `ACCESS_STATE`.
    let desired = unsafe { rem_ptr.read_unaligned() };
    let prev_ptr = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            PreviouslyGrantedAccess
        ))
        .cast::<u32>();
    // SAFETY: `as_ptr` points to caller-owned `ACCESS_STATE`.
    let prev_granted = unsafe { prev_ptr.read_unaligned() };
    let subject_ctx = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            SubjectSecurityContext
        ))
        .cast();
    if desired == 0 {
        // SAFETY: per the contract.
        unsafe { status_out.write(STATUS_SUCCESS) };
        return 1;
    }
    if access_mode == nk_ntabi::io::KERNEL_MODE {
        let granted = ty.resolve_access(desired);
        // SAFETY: caller guarantees `as_ptr` is writable.
        unsafe { prev_ptr.write_unaligned(prev_granted | granted) };
        // SAFETY: caller guarantees `as_ptr` is writable.
        unsafe { rem_ptr.write_unaligned(0) };
        // SAFETY: caller guarantees `status_out` is writable.
        unsafe { status_out.write(STATUS_SUCCESS) };
        return 1;
    }
    let mapping = ty.generic_mapping_copy();
    let mut granted = 0u32;
    let mut status = nk_ntabi::status::STATUS_ACCESS_DENIED;
    let check = |sd: Option<&[u8]>| match sd {
        None => {
            granted = ty.resolve_access(desired);
            status = STATUS_SUCCESS;
            1
        }
        Some(sd_bytes) => {
            // SAFETY: `subject_ctx` is a live subject security context inside `as_ptr`.
            let res = unsafe {
                crate::security::access::check_subject_sd_slice(
                    sd_bytes,
                    subject_ctx,
                    mapping,
                    desired,
                    prev_granted,
                    crate::syscall::capture::PreviousMode::from_raw(access_mode),
                )
            };
            match res {
                Ok(g) => {
                    granted = g;
                    status = STATUS_SUCCESS;
                    1
                }
                Err(st) => {
                    granted = 0;
                    status = st;
                    0
                }
            }
        }
    };
    // SAFETY: `body` is a live OB object.
    let allowed = match unsafe { super::security::with_object_sd(body, check) } {
        Ok(a) => a,
        Err(st) => {
            status = st;
            0
        }
    };
    if allowed != 0 {
        // SAFETY: caller guarantees `as_ptr` is readable.
        let cur_prev = unsafe { prev_ptr.read_unaligned() };
        // SAFETY: caller guarantees `as_ptr` is writable.
        unsafe { prev_ptr.write_unaligned(cur_prev | granted) };
        // SAFETY: caller guarantees `as_ptr` is writable.
        unsafe { rem_ptr.write_unaligned(0) };
        // SAFETY: caller guarantees `status_out` is writable.
        unsafe { status_out.write(STATUS_SUCCESS) };
        1
    } else {
        // SAFETY: per the contract.
        unsafe { status_out.write(status) };
        0
    }
}

/// `ObCheckCreateObjectAccess`: check whether `access_state`'s subject holds
/// `create_access` on `directory_object` using `SeAccessCheck`.
///
/// # Safety
/// `directory_object` is a live OB object; `access_state` points to a valid
/// `ACCESS_STATE`; `access_status` is writable.
pub(crate) unsafe extern "C" fn ObCheckCreateObjectAccess(
    directory_object: *mut c_void,
    create_access: u32,
    access_state: *mut c_void,
    _component_name: *const UNICODE_STRING,
    _type_mutex_locked: u8,
    access_mode: i8,
    access_status: *mut NTSTATUS,
) -> u8 {
    if directory_object.is_null() || access_state.is_null() || access_status.is_null() {
        if !access_status.is_null() {
            // SAFETY: per the contract.
            unsafe { access_status.write(STATUS_INVALID_PARAMETER) };
        }
        return 0;
    }
    if access_mode == nk_ntabi::io::KERNEL_MODE || create_access == 0 {
        // SAFETY: per the contract.
        unsafe { access_status.write(STATUS_SUCCESS) };
        return 1;
    }
    let body = directory_object.cast::<u8>();
    let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
    // SAFETY: `body` is a live OB object.
    let ty = unsafe { type_of(body) };
    let subject_ctx = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            SubjectSecurityContext
        ))
        .cast();
    let mut status = nk_ntabi::status::STATUS_ACCESS_DENIED;
    let check = |sd: Option<&[u8]>| match sd {
        None => {
            status = STATUS_SUCCESS;
            1
        }
        Some(sd_bytes) => {
            // SAFETY: `subject_ctx` is a live subject security context inside `as_ptr`.
            let res = unsafe {
                crate::security::access::check_subject_sd_slice(
                    sd_bytes,
                    subject_ctx,
                    ty.generic_mapping_copy(),
                    create_access,
                    0,
                    crate::syscall::capture::PreviousMode::from_raw(access_mode),
                )
            };
            match res {
                Ok(_) => {
                    status = STATUS_SUCCESS;
                    1
                }
                Err(st) => {
                    status = st;
                    0
                }
            }
        }
    };
    // SAFETY: `body` is a live OB object.
    let allowed = match unsafe { super::security::with_object_sd(body, check) } {
        Ok(a) => a,
        Err(st) => {
            status = st;
            0
        }
    };
    // SAFETY: per the contract.
    unsafe { access_status.write(if allowed != 0 { STATUS_SUCCESS } else { status }) };
    u8::from(allowed != 0)
}

/// `ObAssignSecurity`: compute and assign an object's initial security
/// descriptor from `parent_descriptor` and `access_state->SecurityDescriptor`
/// via `SeAssignSecurity`, logging the resulting descriptor into `ob::security`.
///
/// # Safety
/// Pointers are valid per the NT `ObAssignSecurity` contract.
pub(crate) unsafe extern "C" fn ObAssignSecurity(
    access_state: *mut c_void,
    parent_descriptor: *mut c_void,
    object: *mut c_void,
    object_type: *const ObjectType,
) -> NTSTATUS {
    if access_state.is_null() || object.is_null() || object_type.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(ty) = ObjectType::from_driver_addr(object_type.addr()) else {
        return STATUS_OBJECT_TYPE_MISMATCH;
    };
    let body = object.cast::<u8>();
    let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
    let sd_ptr = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            SecurityDescriptor
        ))
        .cast::<*mut c_void>();
    // SAFETY: `as_ptr` is caller-owned `ACCESS_STATE`.
    let explicit_sd = unsafe { sd_ptr.read_unaligned() };
    let subject_ctx = as_ptr
        .wrapping_byte_add(core::mem::offset_of!(
            nk_ntabi::se::ACCESS_STATE,
            SubjectSecurityContext
        ))
        .cast();
    let is_dir = core::ptr::eq(ty, &raw const DIRECTORY_TYPE);
    let mut new_sd = core::ptr::null_mut();
    // SAFETY: `parent_descriptor` and `explicit_sd` are null or valid security
    // descriptors; `subject_ctx` is a live subject security context.
    let st = unsafe {
        crate::security::descriptor::assign_security_raw(
            parent_descriptor,
            explicit_sd,
            &raw mut new_sd,
            is_dir,
            subject_ctx,
            ty.generic_mapping(),
        )
    };
    if st != STATUS_SUCCESS {
        return st;
    }
    // SAFETY: `new_sd` is a pool block allocated by `assign_security_raw`.
    let copied = unsafe { crate::security::Copies::of(new_sd.cast()) };
    // SAFETY: free the temporary descriptor returned by `assign_security_raw`.
    drop(unsafe { pool::PoolBlock::adopt(new_sd.cast()) });
    let Some(copies) = copied else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let parts = copies.parts();
    let Ok(mut rel) = crate::rt::try_zeroed_bytes(parts.relative_length()) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    if parts.write_relative(&mut rel).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    drop(copies);
    let proc = ty.security_procedure();
    if proc.is_some() {
        let mut rel = rel;
        let rel_ptr = rel.as_mut_ptr();
        let Ok(rel_len) = u32::try_from(rel.len()) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        return crate::kcore::seh::drop_on_unwind(rel, |_| {
            let mut info = 0u32;
            let mut len = rel_len;
            let mut obj_sd = core::ptr::null_mut();
            // SAFETY: `body` is a live OB object of `ty`; `rel` is a valid
            // self-relative SD freed on both normal return and SEH unwind.
            unsafe {
                proc.call(
                    (
                        body.cast(),
                        super::security::ASSIGN_SECURITY_DESCRIPTOR,
                        &raw mut info,
                        rel_ptr.cast(),
                        &raw mut len,
                        &raw mut obj_sd,
                        0,
                        ty.generic_mapping(),
                        nk_ntabi::io::KERNEL_MODE,
                    ),
                    ty.procedure_guard(proc, &Guard::Nothing),
                )
                .unwrap_or(STATUS_SUCCESS)
            }
        });
    }
    // SAFETY: `body` is a live OB object.
    if !unsafe { super::security::set(body, &rel) } {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    STATUS_SUCCESS
}

/// `ObQueryNameInfo`: return the `OBJECT_HEADER_NAME_INFO` pointer preceding
/// `object`'s `OBJECT_HEADER`, or null if the object is unnamed.
///
/// # Safety
/// `object` must be a live OB object body pointer.
pub(crate) unsafe extern "C" fn ObQueryNameInfo(
    object: *mut c_void,
) -> *mut OBJECT_HEADER_NAME_INFO {
    if object.is_null() {
        return core::ptr::null_mut();
    }
    let body = object.cast::<u8>();
    // SAFETY: per the contract, `body` is a live OB object body.
    let info_mask = unsafe { (*header!(body)).InfoMask.load(Ordering::Relaxed) };
    if info_mask & OB_INFOMASK_NAME == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: `OBJECT_HEADER_NAME_INFO` sits immediately before `OBJECT_HEADER`.
    unsafe { header!(body).cast::<OBJECT_HEADER_NAME_INFO>().sub(1) }
}

/// `ObSetHandleAttributes`: update inherit/protect flags on a handle.
///
/// # Safety
/// `handle_flags` points to a readable 2-byte `OBJECT_HANDLE_FLAG_INFORMATION`.
pub(crate) unsafe extern "C" fn ObSetHandleAttributes(
    handle: nk_ntabi::ob::Handle,
    handle_flags: *const u8,
    previous_mode: i8,
) -> NTSTATUS {
    if handle.is_null() || handle_flags.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `handle_flags` points to a readable 2-byte struct.
    let inherit = unsafe { handle_flags.read() } != 0;
    // SAFETY: byte 1 lies within the 2-byte `OBJECT_HANDLE_FLAG_INFORMATION`.
    let protect_from_close = unsafe { handle_flags.wrapping_add(1).read() } != 0;
    // SAFETY: `previous_mode` is the caller-supplied `KPROCESSOR_MODE`.
    let rq = unsafe {
        crate::syscall::capture::Requestor::from_mode(
            crate::syscall::capture::PreviousMode::from_raw(previous_mode),
        )
    };
    super::handle::set_attributes(
        handle.as_u64(),
        nk_object::handles::Attributes {
            inherit,
            protect_from_close,
        },
        &rq,
    )
}

/// `ObSetSecurityDescriptorInfo`: modify an object's security descriptor.
///
/// When `objects_security_descriptor` points at `OBJECT_HEADER.SecurityDescriptor`
/// (the standard OB object case, including `win32kbase!ApplySecurityAttributesToWinsta`),
/// the descriptor is read from and logged back into the deduplicated OB security
/// descriptor store (`ob::security`), supplying Windows' default descriptor as
/// the baseline if the object has none yet.
///
/// # Safety
/// Pointers follow the NT `ObSetSecurityDescriptorInfo` contract.
pub(crate) unsafe extern "C" fn ObSetSecurityDescriptorInfo(
    object: *mut c_void,
    security_information: *const u32,
    security_descriptor: *mut c_void,
    objects_security_descriptor: *mut *mut c_void,
    _pool_type: u32,
    generic_mapping: *const GENERIC_MAPPING,
) -> NTSTATUS {
    if object.is_null()
        || security_information.is_null()
        || security_descriptor.is_null()
        || objects_security_descriptor.is_null()
        || generic_mapping.is_null()
    {
        return STATUS_INVALID_PARAMETER;
    }
    let body = object.cast::<u8>();
    // SAFETY: `body` is a live OB object body.
    let hdr_sd_field = unsafe { &raw mut (*header!(body)).SecurityDescriptor };
    if core::ptr::eq(objects_security_descriptor, hdr_sd_field) {
        // CAS retry loop so concurrent updates to disjoint security-descriptor
        // components (e.g. Owner vs DACL) merge cleanly instead of clobbering.
        for _ in 0..16 {
            // SAFETY: `body` is a live OB object; obtain a referenced baseline SD.
            let (expected_slot, old_ref, used_default) = unsafe {
                let cur = super::security::reference(body);
                if !cur.is_null() {
                    (cur, cur, false)
                } else {
                    let Some(def) = crate::security::default_device_sd() else {
                        return STATUS_INSUFFICIENT_RESOURCES;
                    };
                    (core::ptr::null_mut(), def.into_raw(), true)
                }
            };
            let mut working: *mut c_void = old_ref.cast();
            // SAFETY: `working` points to a valid self-relative SD; `set_security_info_raw`
            // allocates a new pool block in `working` on success without freeing `old_ref`.
            let st = unsafe {
                crate::security::descriptor::set_security_info_raw(
                    security_information,
                    security_descriptor,
                    &raw mut working,
                    generic_mapping,
                )
            };
            // Keep `old_ref` pinned across `security::compare_and_set` so its
            // pool address cannot be freed and reused by a concurrent SD update
            // (pointer-reuse ABA).
            let release_old = || {
                if used_default {
                    // SAFETY: pool block is uniquely owned and no longer referenced.
                    drop(unsafe { pool::PoolBlock::adopt(old_ref) });
                } else {
                    // SAFETY: matches `super::security::reference(body)` above.
                    unsafe { super::security::release_many(old_ref, 1) };
                }
            };
            if st != STATUS_SUCCESS {
                release_old();
                if crate::debug::trace_miss() {
                    crate::debug::print(format_args!(
                        "ob-setsd-err: st={:#x}\n",
                        st.cast_unsigned()
                    ));
                }
                return st;
            }
            // Copy the newly constructed self-relative SD into the OB descriptor store
            // and free the temporary pool block returned by `SeSetSecurityDescriptorInfo`.
            // SAFETY: `working` is a valid self-relative SD pool block from `SeSetSecurityDescriptorInfo`.
            let copied = unsafe { crate::security::Copies::of(working.cast()) };
            // SAFETY: `working` was allocated from pool by `SeSetSecurityDescriptorInfo`.
            drop(unsafe { pool::PoolBlock::adopt(working.cast()) });
            let Some(copies) = copied else {
                release_old();
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            let parts = copies.parts();
            let Ok(mut rel) = crate::rt::try_zeroed_bytes(parts.relative_length()) else {
                release_old();
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            if parts.write_relative(&mut rel).is_err() {
                release_old();
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            // SAFETY: `body` is a live OB object.
            let cas_res = unsafe { super::security::compare_and_set(body, expected_slot, &rel) };
            release_old();
            match cas_res {
                Ok(true) => return STATUS_SUCCESS,
                Ok(false) => continue,
                Err(()) => return STATUS_INSUFFICIENT_RESOURCES,
            }
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // Non-header descriptor slot (e.g. `DEVICE_OBJECT.SecurityDescriptor`):
    // forward directly to `set_security_info_raw`.
    // SAFETY: per the contract.
    unsafe {
        crate::security::descriptor::set_security_info_raw(
            security_information,
            security_descriptor,
            objects_security_descriptor,
            generic_mapping,
        )
    }
}

/// `ObWaitForSingleObject`: wait on an object handle (kernel-mode wrapper around
/// `NtWaitForSingleObject`).
///
/// # Safety
/// `timeout` is null or points to a readable `LARGE_INTEGER`.
pub(crate) unsafe extern "C" fn ObWaitForSingleObject(
    handle: nk_ntabi::ob::Handle,
    alertable: u8,
    timeout: *const i64,
) -> NTSTATUS {
    // SAFETY: kernel-mode export runs in kernel context.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    let timeout_val = (!timeout.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `timeout` points to a readable `LARGE_INTEGER`.
        unsafe { timeout.read_unaligned() }
    });
    match super::event::wait_for_single_object_inner(&rq, handle, alertable, timeout_val) {
        Ok(st) => st.as_raw(),
        Err(e) => e.as_raw(),
    }
}

/// `ObWaitForMultipleObjects`: wait on an array of object handles.
///
/// Microsoft publishes no prototype. `win32kfull.sys` calls it for
/// `MsgWaitForMultipleObjectsEx` with seven arguments, and the pinned
/// kernel uses them so: `access_mode` (one byte) is the mode the handles
/// are looked up in, where user mode needs `SYNCHRONIZE` on each and takes
/// no kernel handle; `wait_type`, `wait_mode` (one byte), `alertable` (one
/// byte) and `timeout` are what `KeWaitForMultipleObjects` is given. The
/// handle array is the caller's own, in kernel memory, whatever the mode.
/// The count, the kind of wait and the handles are judged as
/// `NtWaitForMultipleObjects` judges them
/// (`object::event::wait_on_handles`).
///
/// # Safety
/// `handles` points to `count` handles; `timeout` is null or readable.
pub(crate) unsafe extern "C" fn ObWaitForMultipleObjects(
    count: u32,
    handles: *const nk_ntabi::ob::Handle,
    access_mode: i8,
    wait_type: u32,
    wait_mode: i8,
    alertable: u8,
    timeout: *const i64,
) -> NTSTATUS {
    let (n, all) = match super::event::wait_shape(count, wait_type) {
        Ok(shape) => shape,
        Err(refused) => return refused.as_raw(),
    };
    let mut named = [nk_ntabi::ob::Handle::NULL; super::event::MAXIMUM_WAIT_HANDLES];
    for (index, handle) in named.iter_mut().enumerate().take(n) {
        // SAFETY: `handles` points to `count` handles, and `index < count`.
        *handle = unsafe { handles.wrapping_add(index).read_unaligned() };
    }
    let timeout = (!timeout.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `timeout` points to a readable `LARGE_INTEGER`.
        unsafe { timeout.read_unaligned() }
    });
    // SAFETY: the mode the caller, a driver, asks the handles to be looked
    // up in; nothing is read through the requestor but the handles.
    let rq = unsafe {
        crate::syscall::capture::Requestor::from_mode(
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
        )
    };
    match super::event::wait_on_handles(
        &rq,
        &named[..n],
        all,
        crate::syscall::capture::PreviousMode::from_raw(wait_mode),
        alertable != 0,
        timeout,
    ) {
        Ok(ended) => ended.as_raw(),
        Err(refused) => refused.as_raw(),
    }
}

/// `ObDeleteCapturedInsertInfo`: free captured object-creation info (no-op).
pub(crate) extern "C" fn ObDeleteCapturedInsertInfo(_object: *mut c_void) {}

/// `ObReferenceObjectSafe`: increment `object`'s reference count only if it is
/// currently greater than zero. Returns `1` if referenced, `0` if already dying.
///
/// # Safety
/// `object` must point to an OB object body whose header storage is still readable.
pub(crate) unsafe extern "C" fn ObReferenceObjectSafe(object: *mut c_void) -> u8 {
    if object.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let count = unsafe { pointer_count(object.cast()) };
    let ok = count
        .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
            (c > 0).then(|| c + 1)
        })
        .is_ok();
    u8::from(ok)
}

/// `ObDuplicateObject`: duplicate `source_handle` from `source_process` into
/// `target_process` (kernel-object-pointer form of `NtDuplicateObject`).
///
/// # Safety
/// `source_process` and `target_process` are live `EPROCESS` pointers;
/// `target_handle` is null or writable.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn ObDuplicateObject(
    source_process: *mut crate::process::process::Process,
    source_handle: nk_ntabi::ob::Handle,
    target_process: *mut crate::process::process::Process,
    target_handle: *mut nk_ntabi::ob::Handle,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
    previous_mode: i8,
) -> NTSTATUS {
    if source_process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let prev = crate::syscall::capture::PreviousMode::from_raw(previous_mode);
    // `ObDuplicateObject` is a kernel-mode API: `previous_mode` governs source
    // handle and access validation, while `target_handle` is always a kernel
    // out-pointer (even when `previous_mode == UserMode`, e.g. `win32kbase`
    // duplicating a client DComp shared-section handle into `dwm.exe`).
    // SAFETY: `previous_mode` is the caller-supplied trustworthiness mode of `ObDuplicateObject`.
    let rq = unsafe { crate::syscall::capture::Requestor::from_mode(prev) };
    // SAFETY: `source_process` and `target_process` are live `EPROCESS` pointers
    // (or `target_process` is null).
    match unsafe {
        super::directory::duplicate_object_in(
            source_process,
            source_handle,
            target_process,
            |pending| pending.publish().map(Some),
            desired_access,
            handle_attributes,
            options,
            &rq,
        )
    } {
        Ok((st, duplicated)) => {
            if let Some(h) = duplicated
                && !target_handle.is_null()
            {
                // SAFETY: `target_handle` is a writable kernel pointer per the contract.
                unsafe { target_handle.write_unaligned(h) };
            }
            st.as_raw()
        }
        Err(e) => e.as_raw(),
    }
}

/// `NtCompareObjects`: return `STATUS_SUCCESS` if two handles refer to the
/// same underlying kernel object, else `STATUS_NOT_SAME_OBJECT`.
pub(crate) fn compare_objects(
    rq: &crate::syscall::capture::Requestor<'_>,
    first_handle: nk_ntabi::ob::Handle,
    second_handle: nk_ntabi::ob::Handle,
) -> NtResult {
    let (a, _) = super::handle::reference_for(first_handle.as_u64(), None, 0, rq)?;
    let (b, _) = super::handle::reference_for(second_handle.as_u64(), None, 0, rq)?;
    if a.ptr_eq(&b) {
        Ok(NtSuccess::SUCCESS)
    } else {
        Err(nk_ntabi::nt_err!(0xC000_01AC_u32 as i32)) // STATUS_NOT_SAME_OBJECT
    }
}

/// # Safety
/// `body` is a live object from [`create`].
pub(crate) unsafe fn pointer_count<'a>(body: *mut u8) -> &'a AtomicI64 {
    // SAFETY: per the contract; `OBJECT_HEADER.PointerCount` is `AtomicI64`.
    unsafe { &(*header!(body)).PointerCount }
}

/// # Safety
/// `body` is a live object from [`create`].
pub(crate) unsafe fn handle_count<'a>(body: *mut u8) -> &'a AtomicI64 {
    // SAFETY: per the contract; `OBJECT_HEADER.HandleCount` is `AtomicI64`.
    unsafe { &(*header!(body)).HandleCount }
}

/// The name information in front of an object's header, or null for an
/// object made without.
///
/// # Safety
/// `body` is a live object from [`create`] or [`create_named`].
pub(crate) unsafe fn name_info(body: *mut u8) -> *mut OBJECT_HEADER_NAME_INFO {
    let header = header!(body);
    // SAFETY: per the contract; the mask was written when the object
    // was made and never changes.
    if unsafe { (*header).InfoMask.load(Ordering::Relaxed) } & OB_INFOMASK_NAME == 0 {
        return core::ptr::null_mut();
    }
    header.cast::<OBJECT_HEADER_NAME_INFO>().wrapping_sub(1)
}

/// 16-byte-aligned intrusive link placed immediately before
/// `OBJECT_HEADER_NAME_INFO` on named OB objects so deferred namespace delete
/// checks can be queued without a fixed-capacity table, pool allocation, or
/// spinlock. Keeping `OBJECT_HEADER_NAME_INFO` immediately before
/// `OBJECT_HEADER` preserves the exact Windows layout.
#[repr(C, align(16))]
struct NameCheckLink {
    next: *mut u8,
    _pad: usize,
}

const NAMED_PREFIX_SIZE: usize = size_of::<NameCheckLink>() + size_of::<OBJECT_HEADER_NAME_INFO>();

/// Bit 31 of `OBJECT_HEADER_NAME_INFO.Reserved`: set when a last-handle
/// close (or `ObMakeTemporaryObject`) tried to detach a temporary object's
/// name while at least one by-name lookup pin was still in flight.
const NAME_DELETE_PENDING: u32 = 1 << 31;

/// Bit 30 of `OBJECT_HEADER_NAME_INFO.Reserved`: set while this object is
/// linked on `DEFERRED_NAME_HEAD`, guaranteeing at most one queued entry per
/// object so `NameCheckLink::next` has a single exclusive writer.
const NAME_CHECK_QUEUED: u32 = 1 << 30;

/// Bits 0..30 of `OBJECT_HEADER_NAME_INFO.Reserved`: active lookup pin count.
const NAME_PIN_MASK: u32 = !(NAME_DELETE_PENDING | NAME_CHECK_QUEUED);

/// Operations on a named object's `OBJECT_HEADER_NAME_INFO.Reserved` pin word.
pub(super) enum NamePinOp {
    /// Increment the in-flight lookup pin count (returns `true` if object has name info).
    Pin,
    /// Decrement the in-flight lookup pin count (returns `true` if count hit 0 while
    /// `NAME_DELETE_PENDING` was set).
    Unpin,
    /// Under `NAMESPACE.lock()`: mark `NAME_DELETE_PENDING` and return `true` if
    /// any lookup pin is active; else clear the bit and return `false`.
    TryDeferDelete,
    /// Under `NAMESPACE.lock()`: clear `NAME_DELETE_PENDING` (returns `false`).
    ClearDeletePending,
}

/// Apply `op` atomically to `OBJECT_HEADER_NAME_INFO.Reserved` on `body`.
///
/// # Safety
/// `body` is a live OB object body; `TryDeferDelete` and `ClearDeletePending`
/// require `NAMESPACE.lock()`.
pub(super) unsafe fn name_pin_op(body: *mut u8, op: NamePinOp) -> bool {
    // SAFETY: `body` is a live OB object.
    let info = unsafe { name_info(body) };
    if info.is_null() {
        return false;
    }
    // SAFETY: `info` is valid for named objects; `OBJECT_HEADER_NAME_INFO.Reserved`
    // is reserved for NK's atomic `(NAME_DELETE_PENDING | NAME_CHECK_QUEUED | pin_count)` word.
    let word = unsafe { &(*info).Reserved };
    match op {
        NamePinOp::Pin => {
            let prev = word.fetch_add(1, Ordering::AcqRel);
            debug_assert!((prev & NAME_PIN_MASK) < NAME_PIN_MASK);
            true
        }
        NamePinOp::Unpin => {
            let prev = word.fetch_sub(1, Ordering::AcqRel);
            let count_before = prev & NAME_PIN_MASK;
            debug_assert!(count_before > 0);
            count_before == 1 && (prev & NAME_DELETE_PENDING) != 0
        }
        NamePinOp::TryDeferDelete => {
            let mut cur = word.load(Ordering::Acquire);
            loop {
                let pins = cur & NAME_PIN_MASK;
                let next = if pins != 0 {
                    cur | NAME_DELETE_PENDING
                } else {
                    cur & !NAME_DELETE_PENDING
                };
                match word.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return pins != 0,
                    Err(actual) => cur = actual,
                }
            }
        }
        NamePinOp::ClearDeletePending => {
            word.fetch_and(!NAME_DELETE_PENDING, Ordering::AcqRel);
            false
        }
    }
}

/// Whether an object has a name in the namespace now.
///
/// # Safety
/// `body` is a live object from [`create`] or [`create_named`].
pub(crate) unsafe fn has_name(body: *mut u8) -> bool {
    // SAFETY: `body` is a live OB object.
    let info = unsafe { name_info(body) };
    // SAFETY: non-null `info` is a live `OBJECT_HEADER_NAME_INFO`; Acquire pairs
    // with Release stores in `entered`/`left`.
    !info.is_null() && !unsafe { (*info).Directory.load(Ordering::Acquire) }.is_null()
}

/// Where the pool block of an object begins: at what its type keeps in
/// front (`ObjectType::own_front`), then its name information if it
/// has any, then its header.
///
/// # Safety
/// As [`name_info`].
unsafe fn block(body: *mut u8) -> *mut u8 {
    // SAFETY: `body` is a live OB object.
    let info = unsafe { name_info(body) };
    let headers: *mut u8 = if info.is_null() {
        header!(body).cast()
    } else {
        info.cast::<u8>().wrapping_sub(size_of::<NameCheckLink>())
    };
    // SAFETY: `body` is a live OB object.
    let own_front = unsafe { type_of(body) }.own_front();
    headers.wrapping_sub(own_front)
}

/// The record an object's type keeps at the front of the object's
/// block (`ObjectType::own_front`).
///
/// # Safety
/// `body` is a live object of a type that keeps one.
pub(crate) unsafe fn own_record(body: *mut u8) -> *mut u8 {
    // SAFETY: per the contract.
    unsafe { block(body) }
}

/// Lock-free verification of whether `body` is a live OB-allocated pool object
/// (named or unnamed) of type `expected`, returning the start of its pool block
/// if so (ARCH-C2: avoids taking global `POOL.lock()` on every `FILE_OBJECT`
/// operation). Returns `None` if `body` is null, unaligned, outside direct-map
/// RAM (e.g. a stack or driver-image dummy struct), freed, or of a different
/// object type.
///
/// # Safety
/// `body` is null or a readable pointer to a struct.
pub(crate) unsafe fn verified_block_of_type(
    body: *mut u8,
    expected: &'static ObjectType,
) -> Option<*mut u8> {
    if body.is_null() || body.addr() % 16 != 0 {
        return None;
    }
    let hdr = body.wrapping_sub(OBJECT_BODY);
    if !crate::memory::is_direct_ram(hdr.addr(), OBJECT_BODY) {
        return None;
    }
    let hdr_ptr = hdr.cast::<OBJECT_HEADER>();
    // SAFETY: `hdr` is 16-byte aligned and verified within direct-mapped RAM;
    // atomic reads avoid data races against concurrent refcount/teardown updates.
    let tag = unsafe { (*hdr_ptr).Reserved.load(Ordering::Acquire) };
    // SAFETY: `hdr` is 16-byte aligned and verified within direct-mapped RAM.
    let raw_type = unsafe { (*hdr_ptr).TypeIndex.load(Ordering::Relaxed) };
    // SAFETY: `hdr` is 16-byte aligned and verified within direct-mapped RAM.
    let info_mask = unsafe { (*hdr_ptr).InfoMask.load(Ordering::Relaxed) };
    // SAFETY: `hdr` is 16-byte aligned and verified within direct-mapped RAM.
    let ptr_count = unsafe { (*hdr_ptr).PointerCount.load(Ordering::Acquire) };
    let expected_idx = expected.index();
    // Note: `ptr_count == 0` is still live during `delete()` (e.g. `IRP_MJ_CLOSE`
    // querying per-file-object contexts); `Reserved` is cleared to `0` after
    // `delete_procedure` returns and before `pool::free()`.
    if ptr_count < 0
        || tag != header_tag(hdr.addr() as u64, expected_idx)
        || raw_type != type_index(expected_idx, type_cookie(), hdr.addr() as u64)
    {
        return None;
    }
    let extra = if (info_mask & OB_INFOMASK_NAME) != 0 {
        NAMED_PREFIX_SIZE
    } else {
        0
    };
    let front = expected.own_front() + extra + OBJECT_BODY;
    let candidate = body.wrapping_sub(front);
    if !crate::memory::is_direct_ram(candidate.addr(), front) {
        return None;
    }
    Some(candidate)
}

/// Safely check whether `body` is an OB-allocated pool object (named or
/// unnamed) of type `expected`.
///
/// # Safety
/// `body` is null or a readable pointer to a struct.
pub(crate) unsafe fn is_object_of_type(body: *mut u8, expected: &'static ObjectType) -> bool {
    // SAFETY: per the contract.
    unsafe { verified_block_of_type(body, expected).is_some() }
}

/// Safely return the `own_front` record of an object `body` iff `body` is an
/// OB-allocated pool object of type `expected` whose `own_front` is non-zero.
/// Returns `None` if `body` is null, not in the kernel pool (e.g. a driver's
/// stack-allocated dummy `FILE_OBJECT`), or has a different object type.
///
/// # Safety
/// `body` is null or a readable pointer to a struct.
pub(crate) unsafe fn own_record_if_type(
    body: *mut u8,
    expected: &'static ObjectType,
) -> Option<*mut u8> {
    if expected.own_front() == 0 {
        return None;
    }
    // SAFETY: per the contract.
    unsafe { verified_block_of_type(body, expected) }
}

/// Allocate a zeroed object of `size` bytes and type `ty`, with one
/// reference: the caller's.
///
/// Refuses [`SafeBody`] types registered via [`Kind::register`] /
/// [`Kind::register_plain`]: those must be constructed through
/// [`create_in_place`] so their Rust invariants hold before the header
/// authentication tag is published.
pub(crate) fn create(ty: &'static ObjectType, size: usize) -> Option<*mut u8> {
    if ty.is_safe_body() {
        debug_assert!(
            !ty.is_safe_body(),
            "SafeBody ObjectType must be allocated via create_in_place"
        );
        return None;
    }
    allocate(ty, size, None, true)
}

/// As [`create`], for an object that will be given a name in the
/// namespace (`ob::insert`): `name` is the name it will have in its
/// directory, the last component of its path. The object carries
/// Windows' name information; it is in no directory yet.
///
/// Refuses [`SafeBody`] types registered via [`Kind::register`] /
/// [`Kind::register_plain`].
pub(crate) fn create_named(ty: &'static ObjectType, size: usize, name: &[u16]) -> Option<*mut u8> {
    if ty.is_safe_body() {
        debug_assert!(
            !ty.is_safe_body(),
            "SafeBody ObjectType must be allocated via create_named_in_place"
        );
        return None;
    }
    allocate(ty, size, Some(name), true)
}

/// Allocate an object block with `OBJECT_HEADER` (and optional name prefix)
/// populated. When `publish` is `false`, `OBJECT_HEADER.Reserved` stays zero
/// until body initialization completes.
fn allocate(
    ty: &'static ObjectType,
    size: usize,
    name: Option<&[u16]>,
    publish: bool,
) -> Option<*mut u8> {
    let own = ty.own_front();
    let named = name.is_some();
    let front = own + if named { NAMED_PREFIX_SIZE } else { 0 };
    let name = name.unwrap_or(&[]);
    // A counted string's length is 16 bits.
    let name_bytes = u16::try_from(name.len() * 2).ok()?;
    // The name's characters follow the body.
    let characters = (front + OBJECT_BODY + size).next_multiple_of(align_of::<u16>());
    let block_owner =
        pool::PoolBlock::try_alloc_zeroed(characters + usize::from(name_bytes), TAG).ok()?;
    let block = block_owner.into_raw();
    let header = block.wrapping_add(front).cast::<OBJECT_HEADER>();
    // SAFETY: `block` is a fresh 16-byte-aligned zeroed allocation large enough for `header`.
    unsafe { (*header).PointerCount.store(1, Ordering::Relaxed) };
    let encoded_type = type_index(ty.index(), type_cookie(), header as u64);
    // SAFETY: `header` is exclusively owned inside fresh `block`.
    unsafe { (*header).TypeIndex.store(encoded_type, Ordering::Relaxed) };
    if named {
        let info = block
            .wrapping_add(own + size_of::<NameCheckLink>())
            .cast::<OBJECT_HEADER_NAME_INFO>();
        let buffer = block.wrapping_add(characters).cast::<u16>();
        // SAFETY: `buffer` has room for `name.len()` `u16` units inside fresh `block`.
        unsafe { buffer.copy_from_nonoverlapping(name.as_ptr(), name.len()) };
        // SAFETY: `info` is aligned and exclusively owned inside fresh `block`.
        unsafe {
            (*info).Name = UNICODE_STRING {
                Length: name_bytes,
                MaximumLength: name_bytes,
                Buffer: buffer,
            };
        }
        // SAFETY: `info` is aligned and exclusively owned inside fresh `block`.
        unsafe { (*info).ReferenceCount = 1 };
        // SAFETY: `header` is exclusively owned inside fresh `block`.
        unsafe {
            (*header)
                .InfoMask
                .store(OB_INFOMASK_NAME, Ordering::Relaxed)
        };
    }
    if publish {
        let tag = header_tag(header as u64, ty.index());
        // SAFETY: `header` is initialized and ready for lock-free verification.
        unsafe { (*header).Reserved.store(tag, Ordering::Release) };
    }
    Some(block.wrapping_add(front + OBJECT_BODY))
}

/// True if `body` was allocated with [`create_named`] (carries an
/// `OBJECT_HEADER_NAME_INFO` prefix).
///
/// # Safety
/// `body` is a live OB object body.
pub(crate) unsafe fn has_name_info(body: *mut u8) -> bool {
    // SAFETY: per the contract.
    unsafe { !name_info(body).is_null() }
}

/// Record that a named object is now in `directory` (a directory
/// object), which it holds a reference to for as long as it is there,
/// as on Windows: a directory outlives its name while it has entries.
/// The namespace calls this under its lock.
///
/// # Safety
/// `body` is a live object from [`create_named`]; `directory` is a
/// live directory object.
pub(crate) unsafe fn entered(body: *mut u8, directory: *mut u8) {
    // SAFETY: `directory` is a live directory object.
    unsafe { reference(directory) };
    // SAFETY: `body` is a live named object from `create_named`.
    let info = unsafe { name_info(body) };
    // SAFETY: `info` is valid for named objects; Release pairs with Acquire loads.
    unsafe { (*info).Directory.store(directory.cast(), Ordering::Release) };
}

/// Record that a named object has lost its name: it is in no
/// directory and its name is empty, as Windows leaves it. The
/// namespace calls this under its lock. Returns the directory the
/// object was in, whose reference the caller gives up once that lock
/// is released, or `None` if the object has no `OBJECT_HEADER_NAME_INFO`
/// (e.g. an unnamed object removed via an alias) or had no directory.
///
/// # Safety
/// `body` is a live object from [`create`] or [`create_named`].
#[must_use]
pub(crate) unsafe fn left(body: *mut u8) -> Option<*mut u8> {
    // SAFETY: `body` is a live OB object.
    let info = unsafe { name_info(body) };
    if info.is_null() {
        return None;
    }
    // SAFETY: `info` is valid for named objects.
    let directory = unsafe {
        (*info)
            .Directory
            .swap(core::ptr::null_mut(), Ordering::AcqRel)
    }
    .cast::<u8>();
    // SAFETY: `info` is valid and `NAMESPACE.lock()` serializes name mutations.
    unsafe {
        (*info).Name = UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        };
    }
    (!directory.is_null()).then_some(directory)
}

/// Whether an object is permanent (`OBJ_PERMANENT`): whether its name
/// stays when its last handle closes. Read and written under the
/// namespace's lock.
///
/// # Safety
/// `body` is a live object from [`create`].
pub(crate) unsafe fn permanent(body: *mut u8) -> bool {
    // SAFETY: per the contract; atomic Acquire pairs with `set_permanent`/`set_exclusive`.
    unsafe {
        (*header!(body)).Flags.load(Ordering::Acquire) & nk_ntabi::ob::OB_FLAG_PERMANENT_OBJECT != 0
    }
}

/// Map from exclusive object body pointer to owning process creation sequence
/// number (`OBJ_EXCLUSIVE`, immune to PID reuse).
/// Stored as `Option<BTreeMap<..>>` so the root node is released when empty.
static EXCLUSIVE_OWNERS: crate::kcore::SpinLock<Option<alloc::collections::BTreeMap<usize, u64>>> =
    crate::kcore::SpinLock::new(crate::kcore::spinlock::Rank::TableLeaf, None);

/// Mark an object exclusive (`OBJ_EXCLUSIVE`) to `owner_seq` (from
/// `ps::process::current_process_seq`). Call before namespace insertion.
///
/// # Safety
/// `body` is a live object from [`create`].
pub(crate) unsafe fn set_exclusive(body: *mut u8, owner_seq: u64) {
    // SAFETY: per the contract; atomic RMW avoids racing with `set_permanent`.
    unsafe {
        (*header!(body))
            .Flags
            .fetch_or(nk_ntabi::ob::OB_FLAG_EXCLUSIVE_OBJECT, Ordering::AcqRel);
    }
    EXCLUSIVE_OWNERS
        .lock()
        .get_or_insert_with(alloc::collections::BTreeMap::new)
        .insert(body as usize, owner_seq);
}

/// Enforce `OBJ_EXCLUSIVE`: if `body` is exclusive and `mode` is user mode,
/// require the calling process to match the creating process's sequence number.
///
/// # Safety
/// `body` is a live object from [`create`].
pub(crate) unsafe fn check_exclusive(
    body: *mut u8,
    mode: crate::syscall::capture::PreviousMode,
) -> Result<(), NTSTATUS> {
    if mode.is_kernel() {
        return Ok(());
    }
    // SAFETY: per the contract.
    let is_excl = unsafe {
        (*header!(body)).Flags.load(Ordering::Acquire) & nk_ntabi::ob::OB_FLAG_EXCLUSIVE_OBJECT != 0
    };
    if !is_excl {
        return Ok(());
    }
    let caller = crate::process::process::current_process_seq();
    let owner = EXCLUSIVE_OWNERS
        .lock()
        .as_ref()
        .and_then(|m| m.get(&(body as usize)).copied());
    if owner == Some(caller) {
        Ok(())
    } else {
        Err(STATUS_ACCESS_DENIED)
    }
}

/// Make an object permanent, or temporary.
///
/// # Safety
/// As [`permanent`].
pub(crate) unsafe fn set_permanent(body: *mut u8, permanent: bool) {
    // SAFETY: per the contract; atomic RMW avoids racing with `set_exclusive`.
    unsafe {
        let flags = &(*header!(body)).Flags;
        if permanent {
            flags.fetch_or(nk_ntabi::ob::OB_FLAG_PERMANENT_OBJECT, Ordering::AcqRel);
        } else {
            flags.fetch_and(!nk_ntabi::ob::OB_FLAG_PERMANENT_OBJECT, Ordering::AcqRel);
        }
    }
}

/// The type of an object.
///
/// # Safety
/// `body` is a live object from [`create`].
pub(crate) unsafe fn type_of(body: *mut u8) -> &'static ObjectType {
    let header = header!(body);
    // SAFETY: per the contract; the byte was written by `create`.
    let stored = unsafe { (*header).TypeIndex.load(Ordering::Relaxed) };
    let index = type_index(stored, type_cookie(), header as u64);
    match type_at(index) {
        Some(ty) => ty,
        None => {
            let pc_ptr = header
                .wrapping_byte_add(core::mem::offset_of!(OBJECT_HEADER, PointerCount))
                .cast::<i64>();
            // SAFETY: reading diagnostic field from bad header.
            let pc = unsafe { pc_ptr.read_unaligned() };
            let hc_ptr = header
                .wrapping_byte_add(core::mem::offset_of!(OBJECT_HEADER, HandleCount))
                .cast::<i64>();
            // SAFETY: reading diagnostic field from bad header.
            let hc = unsafe { hc_ptr.read_unaligned() };
            crate::debug::bugcheck(format_args!(
                "0x00000189 BAD_OBJECT_HEADER: an object's header names no type \
                 (body={body:#p} stored={stored:#x} index={index} pc={pc} hc={hc})"
            ))
        }
    }
}

/// [`ObGetObjectType`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obgetobjecttype):
/// return the `OBJECT_TYPE` pointer of a live kernel object.
///
/// # Safety
/// `object` is a live object body created by the object manager.
pub(crate) unsafe extern "C" fn ObGetObjectType(object: *mut c_void) -> *const OBJECT_TYPE {
    if object.is_null() {
        return core::ptr::null();
    }
    // SAFETY: per the contract.
    let ty = unsafe { type_of(object.cast()) };
    ty.0.get()
}

/// Take a reference. Returns the new count.
///
/// # Safety
/// `body` is a live object from [`create`] to which the caller already
/// holds a reference, or which it found under a lock that keeps it
/// alive.
pub(crate) unsafe fn reference(body: *mut u8) -> i64 {
    // SAFETY: per the contract. Check 0->1 resurrection and i64 overflow.
    let prev = unsafe { pointer_count(body) }.fetch_add(1, Ordering::AcqRel);
    if prev <= 0 || prev >= i64::MAX - 1 {
        crate::debug::bugcheck(format_args!(
            "0x00000018 REFERENCE_BY_POINTER: invalid PointerCount {prev} on reference (body={body:#p})"
        ));
    }
    prev + 1
}

/// Delete an object: its type's procedure releases what it owns, then
/// its memory goes.
///
/// # Safety
/// `body` is an object from [`create`] that nothing refers to any more.
unsafe fn delete(body: *mut u8) {
    let hdr = header!(body);
    let create_info_ptr = hdr
        .wrapping_byte_add(core::mem::offset_of!(OBJECT_HEADER, ObjectCreateInfo))
        .cast::<*mut c_void>();
    // SAFETY: `body` is uniquely owned with zero references.
    let create_info = unsafe { create_info_ptr.replace(core::ptr::null_mut()) };
    if !create_info.is_null() {
        // SAFETY: `create_info` was boxed in `ObCreateObject` and is uniquely owned here.
        drop(unsafe { alloc::boxed::Box::from_raw(create_info.cast::<PendingCreate>()) });
    }
    // SAFETY: `body` is a live object being deleted.
    let ty = unsafe { type_of(body) };
    let del = ty.delete_procedure();
    let guard = ty.procedure_guard(del, &Guard::Base(Unhandled::KernelMode));
    // SAFETY: `del` is the type's delete procedure invoked on `body`.
    let _ = unsafe { del.call((body.cast(),), guard) };
    // SAFETY: `hdr` remains valid until `pool::free` below.
    let flags = unsafe { (*hdr).Flags.load(Ordering::Acquire) };
    if flags & nk_ntabi::ob::OB_FLAG_EXCLUSIVE_OBJECT != 0 {
        let mut guard = EXCLUSIVE_OWNERS.lock();
        if let Some(map) = guard.as_mut() {
            map.remove(&(body as usize));
            if map.is_empty() {
                *guard = None;
            }
        }
    }
    // SAFETY: `body` has zero references and is being torn down.
    unsafe { super::security::object_freed(body) };
    // Clear the lock-free header authentication tag before returning the
    // block to the pool so stale/reallocated memory never matches.
    // SAFETY: `hdr` is uniquely owned until `pool::free` below.
    unsafe { (*hdr).Reserved.store(0, Ordering::Release) };
    // SAFETY: `body` is uniquely owned with zero references.
    let blk = unsafe { block(body) };
    // SAFETY: `blk` is the pool allocation base of `body`, now unreferenced.
    drop(unsafe { pool::PoolBlock::adopt(blk) });
}

/// Captured creation state attached to `OBJECT_HEADER.ObjectCreateInfo`
/// between [`ObCreateObject`] and [`ObInsertObject`].
struct PendingCreate {
    root: *mut c_void,
    path: alloc::vec::Vec<u16>,
    attributes: u32,
    sd: Option<crate::security::Copies>,
    probe_mode: crate::syscall::capture::PreviousMode,
}

/// [`ObCreateObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obcreateobject):
/// allocate an object of `object_type` and `body_size` bytes with captured
/// `OBJECT_ATTRIBUTES`, ready for [`ObInsertObject`].
///
/// # Safety
/// `object_type` is a valid `OBJECT_TYPE`; `object_attributes` is null or
/// satisfies `probe_mode`; `object` is writable.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn ObCreateObject(
    probe_mode: i8,
    object_type: *const ObjectType,
    object_attributes: *const nk_ntabi::ob::OBJECT_ATTRIBUTES,
    _ownership_mode: i8,
    _parse_context: *mut c_void,
    body_size: u32,
    _paged_pool_charge: u32,
    _non_paged_pool_charge: u32,
    object: *mut *mut c_void,
) -> NTSTATUS {
    if object_type.is_null() || object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(ty) = ObjectType::from_driver_addr(object_type.addr()) else {
        return STATUS_OBJECT_TYPE_MISMATCH;
    };
    // Refuse driver `ObCreateObject` for NK-private types (`SafeBody` types,
    // `PROCESS_TYPE`, `THREAD_TYPE`) so a misbehaving driver cannot mint
    // arbitrary-size zeroed bodies that kernel code later borrows.
    if ty.is_nk_private() {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    let probe_mode = crate::syscall::capture::PreviousMode::from_raw(probe_mode);
    // SAFETY: `probe_mode` is the caller-supplied `KPROCESSOR_MODE`.
    let rq = unsafe { crate::syscall::capture::Requestor::from_mode(probe_mode) };
    // SAFETY: `object_attributes` is null or validated by `capture_object_attributes`.
    let oa = match unsafe {
        crate::syscall::capture::ddi::capture_object_attributes(object_attributes, &rq)
    } {
        Ok(oa) => oa,
        Err(st) => return st,
    };
    let (root, path, attributes, sd) = match oa {
        Some(mut oa) => {
            let sd = match oa.take_security_descriptor() {
                Ok(sd) => sd,
                Err(st) => return st,
            };
            (
                oa.root(),
                oa.take_name().unwrap_or_default(),
                oa.attributes(),
                sd,
            )
        }
        None => (core::ptr::null_mut(), alloc::vec::Vec::new(), 0, None),
    };
    let body = if path.is_empty() {
        create(ty, body_size as usize)
    } else {
        create_named(ty, body_size as usize, super::leaf(&path))
    };
    let Some(body) = body else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Ok(pending) = crate::rt::try_box(PendingCreate {
        root,
        path,
        attributes,
        sd,
        probe_mode,
    }) else {
        // SAFETY: `body` was just created and not yet exposed to any caller.
        unsafe { dereference(body) };
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let hdr = header!(body);
    // SAFETY: fresh object owned exclusively by this call.
    unsafe { (*hdr).ObjectCreateInfo = alloc::boxed::Box::into_raw(pending).cast() };
    // SAFETY: caller guarantees `object` is writable.
    unsafe { object.write_unaligned(body.cast()) };
    STATUS_SUCCESS
}

/// [`ObInsertObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obinsertobject):
/// insert an object allocated by [`ObCreateObject`] into the namespace (if
/// named) and optionally open a handle to it. Always consumes the caller's
/// creation reference on `object`, as Windows does.
///
/// # Safety
/// `object` was returned by [`ObCreateObject`]; `new_object` and `handle` are
/// null or writable.
pub(crate) unsafe extern "C" fn ObInsertObject(
    object: *mut c_void,
    access_state: *mut c_void,
    desired_access: u32,
    object_pointer_bias: u32,
    new_object: *mut *mut c_void,
    handle: *mut nk_ntabi::ob::Handle,
) -> NTSTATUS {
    use nk_ntabi::ob::{OBJ_EXCLUSIVE, OBJ_INHERIT, OBJ_OPENIF, OBJ_PERMANENT};
    if object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let body = object.cast::<u8>();
    // SAFETY: `object` is a live object from `ObCreateObject`; adopt the
    // creator's reference into `ObRef` so every exit path consumes it.
    let creator_ref = unsafe { ObRef::adopt(body) };
    let create_info_ptr = header!(body)
        .wrapping_byte_add(core::mem::offset_of!(OBJECT_HEADER, ObjectCreateInfo))
        .cast::<*mut c_void>();
    // SAFETY: `creator_ref` keeps `body` alive.
    let raw = unsafe { create_info_ptr.replace(core::ptr::null_mut()) };
    let pending = (!raw.is_null()).then(|| {
        // SAFETY: `raw` was boxed in `ObCreateObject` and uniquely claimed above.
        unsafe { alloc::boxed::Box::from_raw(raw.cast::<PendingCreate>()) }
    });
    let (root, path, attributes, sd, probe_mode) = match pending {
        Some(p) => (p.root, p.path, p.attributes, p.sd, p.probe_mode),
        None => (
            core::ptr::null_mut(),
            alloc::vec::Vec::new(),
            0,
            None,
            crate::syscall::capture::PreviousMode::Kernel,
        ),
    };
    let start = if path.is_empty() {
        None
    } else {
        // SAFETY: `probe_mode` was recorded from `ObCreateObject`'s validated `probe_mode`.
        let res = unsafe {
            super::resolve_namespace_root(
                nk_ntabi::ob::Handle::from_raw(root),
                false,
                &crate::syscall::capture::Requestor::from_mode(probe_mode),
            )
        };
        match res {
            Ok(s) => s,
            Err(st) => {
                if crate::debug::trace_miss() {
                    crate::debug::print(format_args!(
                        "ob-insert-err: resolve_root root={root:p} mode={} st={:#x}\n",
                        probe_mode.as_i8(),
                        st.cast_unsigned()
                    ));
                }
                return st;
            }
        }
    };
    if attributes & OBJ_EXCLUSIVE != 0 {
        // SAFETY: `body` is a fresh object not yet visible in the namespace.
        unsafe { set_exclusive(body, crate::process::process::current_process_seq()) };
    }
    let ty = creator_ref.object_type();
    let is_dir = core::ptr::eq(ty, &raw const DIRECTORY_TYPE);
    let parent = if path.is_empty() {
        None
    } else {
        super::resolve_parent_dir_ref(start.as_ref(), &path)
    };
    let mapping = ty.generic_mapping_copy();
    let sec_required = (ty.initializer().ObjectTypeFlags & SECURITY_REQUIRED) != 0;
    // SAFETY: `probe_mode` was validated when `ObCreateObject` captured `OBJECT_ATTRIBUTES`.
    let rq = unsafe { crate::syscall::capture::Requestor::from_mode(probe_mode) };
    let assigned_bytes = if path.is_empty() && sd.is_none() && !sec_required {
        None
    } else {
        match crate::security::assign_created_sd_from_copies(
            parent.as_ref(),
            sd.as_ref(),
            is_dir,
            &mapping,
            &rq,
        ) {
            Ok(Some(bytes)) => Some(bytes),
            Ok(None) => {
                if let Some(ref copies) = sd {
                    let parts = copies.parts();
                    let len = parts.relative_length();
                    let Ok(mut rel) = crate::rt::try_vec_with_capacity::<u8>(len) else {
                        return STATUS_INSUFFICIENT_RESOURCES;
                    };
                    rel.resize(len, 0);
                    if parts.write_relative(&mut rel).is_err() {
                        return STATUS_INVALID_SECURITY_DESCR;
                    }
                    Some(rel)
                } else {
                    None
                }
            }
            Err(st) => return st,
        }
    };
    drop(parent);
    if let Some(ref bytes) = assigned_bytes
        && !creator_ref.set_security(bytes)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    let existing_ref: Option<ObRef> = if path.is_empty() {
        drop(start);
        None
    } else {
        // SAFETY: `creator_ref` keeps `body` alive; keep any `OBJ_OPENIF` match
        // name-pinned through access checking and handle insertion.
        let inserted = unsafe {
            super::insert_named_ref(
                start.as_ref(),
                &path,
                body,
                ty,
                attributes & OBJ_PERMANENT != 0,
                attributes & OBJ_OPENIF != 0,
                probe_mode,
            )
        };
        drop(start);
        match inserted {
            Ok(existing) => existing,
            Err(st) => {
                if crate::debug::trace_miss() {
                    crate::debug::print(format_args!(
                        "ob-insert-err: insert_named path=\"{}\" st={:#x}\n",
                        alloc::string::String::from_utf16_lossy(&path),
                        st.cast_unsigned()
                    ));
                }
                return st;
            }
        }
    };
    let (target_ref, existed) = match &existing_ref {
        Some(existing) => (existing, true),
        None => (&creator_ref, false),
    };
    let target = target_ref.body;

    // Forward `ACCESS_STATE` remaining/previously-granted rights when provided.
    let (eff_desired, prev_granted) = if !access_state.is_null() {
        let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
        let rem_ptr = as_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::se::ACCESS_STATE,
                RemainingDesiredAccess
            ))
            .cast::<u32>();
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        let remaining = unsafe { rem_ptr.read_unaligned() };
        let prev_ptr = as_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::se::ACCESS_STATE,
                PreviouslyGrantedAccess
            ))
            .cast::<u32>();
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        let prev = unsafe { prev_ptr.read_unaligned() };
        let d = if desired_access != 0 {
            desired_access
        } else {
            remaining
        };
        (d, prev)
    } else {
        (desired_access, 0)
    };

    // Enforce SD / OBJ_EXCLUSIVE access check when `OBJ_OPENIF` opened an
    // existing object, and resolve generic rights for newly created handles.
    let granted = if existed {
        let force_check = (attributes & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0;
        match target_ref.check_access_with_prev(eff_desired, prev_granted, probe_mode, force_check)
        {
            Ok(g) => g,
            Err(st) => return st,
        }
    } else {
        ty.resolve_access(eff_desired) | prev_granted
    };
    if !access_state.is_null() {
        let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
        let prev_ptr = as_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::se::ACCESS_STATE,
                PreviouslyGrantedAccess
            ))
            .cast::<u32>();
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        unsafe { prev_ptr.write_unaligned(granted) };
        let rem_ptr = as_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                nk_ntabi::se::ACCESS_STATE,
                RemainingDesiredAccess
            ))
            .cast::<u32>();
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        unsafe { rem_ptr.write_unaligned(0) };
    }

    for _ in 0..object_pointer_bias {
        let _ = target_ref.clone().into_raw();
    }
    if !new_object.is_null() {
        // SAFETY: per the contract.
        unsafe { new_object.write_unaligned(target.cast()) };
    }
    if !handle.is_null() {
        let kernel_handle =
            super::handle::is_kernel_handle_open_raw(probe_mode.is_kernel(), attributes);
        let opened = target_ref.open_handle_with_reason(
            granted,
            nk_object::handles::Attributes {
                inherit: attributes & OBJ_INHERIT != 0,
                protect_from_close: false,
            },
            kernel_handle,
            u32::from(existed),
        );
        match opened {
            Ok(h) => {
                // SAFETY: per the contract.
                unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::from_u64(h)) };
            }
            Err(st) => {
                for _ in 0..object_pointer_bias {
                    // SAFETY: undo bias references taken above.
                    unsafe { dereference(target) };
                }
                if !new_object.is_null() {
                    // SAFETY: clear output pointer on failure.
                    unsafe { new_object.write_unaligned(core::ptr::null_mut()) };
                }
                if !existed && !path.is_empty() {
                    // Undo namespace publication of the newly inserted object
                    // via `make_temporary` so any concurrent lookup pin or
                    // open handle is respected.
                    creator_ref.make_temporary();
                }
                return st;
            }
        }
    }
    drop(existing_ref);
    drop(creator_ref);
    if existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    }
}

/// The objects waiting to be deleted by a worker thread, newest first,
/// linked through their headers as Windows links them: `NextToFree`
/// shares its place with the handle count, which no longer counts
/// anything.
// ATOMIC(protocol(Deferred Object Reclamation)): lock-free Treiber stack of objects deferred to PASSIVE_LEVEL deletion
static DEFERRED: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());

/// The work item that deletes deferred objects: queued whenever `DEFERRED`
/// becomes non-empty and `DEFERRED_QUEUED` flips `false -> true`. Each worker
/// invocation pops one item exclusively while `DEFERRED_QUEUED` remains `true`
/// (single-popper MPSC), then clears `DEFERRED_QUEUED` and re-queues itself if
/// more objects remain before invoking `delete(body)` concurrently.
struct DeferredWork(UnsafeCell<WORK_QUEUE_ITEM>);

// SAFETY: reached only through `ExQueueWorkItem`, which locks.
unsafe impl Sync for DeferredWork {}

static DEFERRED_WORK: DeferredWork = DeferredWork(UnsafeCell::new(WORK_QUEUE_ITEM {
    List: LIST_ENTRY {
        Flink: core::ptr::null_mut(),
        Blink: core::ptr::null_mut(),
    },
    WorkerRoutine: DriverFn::some(delete_deferred),
    Parameter: core::ptr::null_mut(),
}));

/// Whether `DEFERRED_WORK` is currently queued (prevents double-queueing while
/// allowing a worker to re-queue immediately after popping one item so a
/// blocking delete never stalls subsequent deferred objects).
// ATOMIC(protocol(Deferred Object Reclamation)): single-consumer work-item latch Dekker-paired with DEFERRED stacks
static DEFERRED_QUEUED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Static DPC used by [`defer`] when the final reference drops while holding a
/// ranked NK spin lock or above `DISPATCH_LEVEL`. Queueing a DPC only takes
/// `Rank::DpcQueue (240)` at `HIGH_LEVEL` — never `Rank::WorkQueue` or
/// `ObjectLock` — and when the DPC runs at `DISPATCH_LEVEL` with no locks held
/// it hands `DEFERRED_WORK` to the critical worker pool.
struct DeferredDpc(UnsafeCell<core::mem::MaybeUninit<nk_ntabi::ke::KDPC>>);

// SAFETY: accessed only through `KeInitializeDpc` (once in `init`) and
// `KeInsertQueueDpc` (which serializes on `Rank::DpcQueue`).
unsafe impl Sync for DeferredDpc {}

static DEFERRED_DPC: DeferredDpc = DeferredDpc(UnsafeCell::new(core::mem::MaybeUninit::uninit()));

/// Intrusive lock-free MPSC stack head for deferred namespace delete checks
/// when a lookup-pinned [`ObRef`] drops at `>= DISPATCH_LEVEL`, under a
/// spinlock, or while holding a passive lock at or above `PassiveRank::Namespace`.
///
/// Each named object carries its own `NameCheckLink` immediately before
/// `OBJECT_HEADER_NAME_INFO` and is gated by `NAME_CHECK_QUEUED` so at most
/// one entry per object is linked at a time (unbounded capacity, zero drops,
/// zero allocation). `DEFERRED_QUEUED` serializes the pop section in
/// [`delete_deferred`] (single consumer), eliminating pop-side ABA.
// ATOMIC(protocol(Deferred Object Reclamation)): lock-free Treiber stack of deferred namespace delete checks
static DEFERRED_NAME_HEAD: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());

/// Pointer to a named object's intrusive `NameCheckLink::next` slot.
///
/// # Safety
/// `info` is a non-null `OBJECT_HEADER_NAME_INFO` allocated by `allocate()`.
#[inline]
unsafe fn next_name_check(info: *mut OBJECT_HEADER_NAME_INFO) -> *mut *mut u8 {
    info.cast::<NameCheckLink>()
        .wrapping_sub(1)
        .wrapping_byte_add(core::mem::offset_of!(NameCheckLink, next))
        .cast()
}

fn has_deferred_work() -> bool {
    // SeqCst: pairs with `defer`/`defer_name_check` push + `DEFERRED_QUEUED` Dekker.
    !DEFERRED.load(Ordering::SeqCst).is_null()
        || !DEFERRED_NAME_HEAD.load(Ordering::SeqCst).is_null()
}

/// Schedule `DEFERRED_WORK` (directly if at `<= DISPATCH_LEVEL` with no ranked
/// spinlocks held, or via `DEFERRED_DPC` otherwise).
///
/// # Safety
/// No Band 4 (`HIGH_LEVEL`, rank >= `DpcQueue`) lock is held.
unsafe fn schedule_deferred_work() {
    if crate::kcore::spinlock::held_depth() > 0 || irql::current() > irql::DISPATCH_LEVEL {
        // SeqCst: pairs with `delete_deferred`'s store(DEFERRED_QUEUED=false)/has_deferred_work Dekker.
        if !DEFERRED_QUEUED.load(Ordering::SeqCst) {
            // SAFETY: `DEFERRED_DPC` was initialized in `init`; queueing an
            // already-queued DPC is a safe no-op.
            unsafe {
                crate::kcore::dpc::insert_queue(
                    DEFERRED_DPC.0.get().cast(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                );
            }
        }
    // SeqCst: pairs with `delete_deferred`'s store(DEFERRED_QUEUED=false)/has_deferred_work Dekker.
    } else if !DEFERRED_QUEUED.swap(true, Ordering::SeqCst) {
        // SAFETY: `DEFERRED_QUEUED` flipped `false -> true`, so the static work
        // item is not currently on any queue.
        unsafe { crate::executive::work::queue_raw(DEFERRED_WORK.0.get(), CRITICAL_WORK_QUEUE) };
    }
}

/// Defer a namespace delete check for `body` to `DEFERRED_WORK` at
/// `PASSIVE_LEVEL` with no locks held.
///
/// # Safety
/// `body` is a live referenced OB object; no Band 4 (`HIGH_LEVEL`, rank >=
/// `DpcQueue`) lock is held.
pub(super) unsafe fn defer_name_check(body: *mut u8) {
    // SAFETY: `body` is live and referenced by the caller.
    let info = unsafe { name_info(body) };
    if info.is_null() {
        return;
    }
    // SAFETY: `info` is valid for named objects; `Reserved` is NK's atomic pin word.
    let word = unsafe { &(*info).Reserved };
    if (word.fetch_or(NAME_CHECK_QUEUED, Ordering::AcqRel) & NAME_CHECK_QUEUED) != 0 {
        return;
    }
    // SAFETY: `body` is live and referenced; holds a reference for the deferred worker.
    unsafe { reference(body) };
    // SAFETY: `info` is a non-null `OBJECT_HEADER_NAME_INFO` allocated by `allocate()`.
    let link = unsafe { next_name_check(info) };
    let mut head = DEFERRED_NAME_HEAD.load(Ordering::Acquire);
    loop {
        // SAFETY: `NAME_CHECK_QUEUED` guarantees exclusive ownership of `NameCheckLink::next`
        // until the worker pops `body` and clears the bit.
        unsafe { link.write(head) };
        // SeqCst: pairs with `delete_deferred`'s clear(DEFERRED_QUEUED)/load(DEFERRED_NAME_HEAD) Dekker.
        match DEFERRED_NAME_HEAD.compare_exchange_weak(
            head,
            body,
            Ordering::SeqCst,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(now) => head = now,
        }
    }
    // SAFETY: no Band 4 spinlock is held by caller precondition.
    unsafe { schedule_deferred_work() };
}

/// DPC trampoline for [`defer`]: runs at `DISPATCH_LEVEL` with `held_depth() == 0`
/// and queues `DEFERRED_WORK` if any deferred objects remain unclaimed.
///
/// # Safety
/// Called as a DPC routine.
unsafe extern "C" fn deferred_dpc_cb(
    _: *mut nk_ntabi::ke::KDPC,
    _: *mut c_void,
    _: *mut c_void,
    _: *mut c_void,
) {
    // SeqCst: pairs with `delete_deferred`'s store(DEFERRED_QUEUED=false)/has_deferred_work Dekker.
    if has_deferred_work() && !DEFERRED_QUEUED.swap(true, Ordering::SeqCst) {
        // SAFETY: `DEFERRED_QUEUED` flipped `false -> true`.
        unsafe { crate::executive::work::queue_raw(DEFERRED_WORK.0.get(), CRITICAL_WORK_QUEUE) };
    }
}

/// Leave an object's deletion to a worker thread, which runs at
/// `PASSIVE_LEVEL`. Windows does this for an object whose last
/// reference goes where its delete procedure cannot run.
///
/// When called with any ranked spin lock held or above `DISPATCH_LEVEL`,
/// dispatches through [`DEFERRED_DPC`] (`Rank::DpcQueue`) rather than calling
/// `ExQueueWorkItem` (`Rank::WorkQueue` + `ObjectLock`) directly under the
/// caller's lock.
///
/// # Safety
/// `body` is an object from [`create`] that nothing refers to any more; no
/// Band 4 (`HIGH_LEVEL`, rank >= `DpcQueue`) lock is held.
unsafe fn defer(body: *mut u8) {
    let mut head = DEFERRED.load(Ordering::Acquire);
    loop {
        // SAFETY: per the contract: the header is this function's alone
        // until the object is on the list.
        unsafe { next_to_free!(body).write(head) };
        // SeqCst: pairs with `delete_deferred`'s clear(DEFERRED_QUEUED)/load(DEFERRED) Dekker.
        match DEFERRED.compare_exchange_weak(head, body, Ordering::SeqCst, Ordering::Acquire) {
            Ok(_) => break,
            Err(now) => head = now,
        }
    }
    // SAFETY: per caller contract.
    unsafe { schedule_deferred_work() };
}

/// Pop one deferred object from `DEFERRED` (and one deferred namespace delete
/// check if queued), re-queue `DEFERRED_WORK` if more items remain so other
/// critical workers can process them concurrently, and execute the popped work.
///
/// # Safety
/// Called as a work routine.
unsafe extern "C" fn delete_deferred(_: *mut c_void) {
    // Pop a single item from the lock-free delete stack.
    let body = loop {
        // SeqCst: pairs with `defer`'s push CAS and `DEFERRED_QUEUED` Dekker.
        let head = DEFERRED.load(Ordering::SeqCst);
        if head.is_null() {
            break core::ptr::null_mut();
        }
        // SAFETY: `head` is a deferred unreferenced object; we read its link
        // while still owning the pop attempt (re-verified by CAS).
        // SeqCst: pairs with `defer`'s push CAS and `DEFERRED_QUEUED` Dekker.
        let next = unsafe { next_to_free!(head).read() };
        if DEFERRED
            .compare_exchange_weak(head, next, Ordering::SeqCst, Ordering::Acquire)
            .is_ok()
        {
            break head;
        }
    };
    // Pop a single item from the intrusive deferred name-check stack.
    let name_body = loop {
        // SeqCst: pairs with `defer_name_check`'s push CAS and `DEFERRED_QUEUED` Dekker.
        let head = DEFERRED_NAME_HEAD.load(Ordering::SeqCst);
        if head.is_null() {
            break core::ptr::null_mut();
        }
        // SAFETY: `head` carries a counted reference from `defer_name_check`.
        let info = unsafe { name_info(head) };
        // SAFETY: `info` is a non-null `OBJECT_HEADER_NAME_INFO` on a deferred named object.
        let link = unsafe { next_name_check(info) };
        // SAFETY: `DEFERRED_QUEUED` serializes consumers while popping.
        let next = unsafe { link.read() };
        // SeqCst: pairs with `defer_name_check`'s push CAS and `DEFERRED_QUEUED` Dekker.
        if DEFERRED_NAME_HEAD
            .compare_exchange_weak(head, next, Ordering::SeqCst, Ordering::Acquire)
            .is_ok()
        {
            break head;
        }
    };
    // `ex::work` already unlinked `DEFERRED_WORK` before invoking us; mark it
    // available and re-queue immediately if more deferred items remain.
    // SeqCst: pairs with `defer`/`defer_name_check`'s push CAS + `DEFERRED_QUEUED` Dekker.
    DEFERRED_QUEUED.store(false, Ordering::SeqCst);
    if has_deferred_work() && !DEFERRED_QUEUED.swap(true, Ordering::SeqCst) {
        // SAFETY: `DEFERRED_QUEUED` flipped `false -> true`.
        unsafe { crate::executive::work::queue_raw(DEFERRED_WORK.0.get(), CRITICAL_WORK_QUEUE) };
    }
    if !name_body.is_null() {
        // Clear `NAME_CHECK_QUEUED` before running the check so a concurrent
        // unpin can safely re-enqueue `name_body` if needed; we no longer touch
        // `NameCheckLink::next` after popping above.
        // SAFETY: `name_body` carries a counted reference from `defer_name_check`.
        let info = unsafe { name_info(name_body) };
        if !info.is_null() {
            // SAFETY: `info` is valid while `name_body` is referenced.
            // SeqCst: pairs with `defer_name_check`'s `fetch_or(NAME_CHECK_QUEUED)` and `check_deferred_name_delete_inline`.
            unsafe {
                (*info)
                    .Reserved
                    .fetch_and(!NAME_CHECK_QUEUED, Ordering::SeqCst);
            }
        }
        // SAFETY: `name_body` is referenced and we are at `PASSIVE_LEVEL` with no locks held.
        unsafe { super::check_deferred_name_delete_inline(name_body) };
        // SAFETY: releases the reference taken by `defer_name_check`.
        unsafe { dereference(name_body) };
    }
    if !body.is_null() {
        // SAFETY: `body` was popped exclusively by this worker and has no refs.
        unsafe { delete(body) };
    }
}

/// Drop a reference; the last one frees the object. Returns the new
/// count.
///
/// An object whose delete procedure calls a driver (an open file) is
/// deleted at `PASSIVE_LEVEL`: if its last reference goes above that,
/// a worker thread deletes it later.
///
/// # Safety
/// `body` is a live object from [`create`] and the caller owns one of
/// its references, which it gives up.
pub(crate) unsafe fn dereference(body: *mut u8) -> i64 {
    // SAFETY: per the contract.
    let left = unsafe { pointer_count(body) }.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        let level = irql::current();
        // SAFETY: `body` is a live object whose last reference just dropped.
        let passive_delete = unsafe { type_of(body) }.deletes_at_passive();
        if crate::kcore::spinlock::held_depth() > 0
            || level > irql::DISPATCH_LEVEL
            || (passive_delete
                && (level != irql::PASSIVE_LEVEL
                    || crate::executive::pushlock::holds_inner_passive_lock()))
        {
            // SAFETY: nothing refers to `body` anymore; defer to worker/DPC.
            unsafe { defer(body) };
        } else {
            // SAFETY: nothing refers to `body` anymore; safe to delete inline.
            unsafe { delete(body) };
        }
    } else if left < 0 {
        // SAFETY: `body` is an OB object whose header we just read.
        let ty_name = alloc::string::String::from_utf16_lossy(unsafe { type_of(body).name() });
        crate::debug::bugcheck(format_args!(
            "0x00000018 REFERENCE_BY_POINTER: an object was dereferenced more often than referenced \
             (type={ty_name} body={body:#p} left={left})"
        ));
    }
    left
}

/// Marker for an [`ObRef`] whose body type has not yet been recovered.
pub(crate) enum Untyped {}

/// Marker for driver-visible `#[repr(C)]` Windows ABI structs (and plain byte
/// arrays) that may be wrapped in [`Opaque<T>`] inside a [`SafeBody`].
///
/// Restricting `Opaque<T>`'s `Send`/`Sync` to `T: ForeignAbi` prevents arbitrary
/// Rust interior-mutable types (such as `Cell<T>`) from becoming `Sync` via
/// `Opaque`.
///
/// # Safety
/// `Self` is a foreign-ABI C struct or raw byte prefix whose all-zero bit
/// pattern is a valid uninitialized/initial state and whose storage is accessed
/// solely via raw pointers under driver-ABI / explicit synchronization rules
/// (never via Rust `&Self` / `&mut Self` references).
pub(crate) unsafe trait ForeignAbi: 'static {}

// SAFETY: driver-visible Windows ABI dispatcher, lock, list, rundown, and work-item structs.
unsafe impl ForeignAbi for nk_ntabi::ke::KEVENT {}
// SAFETY: as above.
unsafe impl ForeignAbi for nk_ntabi::ke::KWAIT_BLOCK {}
// SAFETY: as above.
unsafe impl ForeignAbi for nk_ntabi::ke::KTIMER {}
// SAFETY: as above.
unsafe impl ForeignAbi for nk_ntabi::ke::KTIMER2 {}
// SAFETY: as above.
unsafe impl ForeignAbi for nk_ntabi::ke::KDPC {}
// SAFETY: as above.
unsafe impl ForeignAbi for nk_ntabi::ke::KENTROPY_TIMING_STATE {}
// SAFETY: as above.
unsafe impl ForeignAbi for nk_ntabi::ke::LIST_ENTRY {}
// SAFETY: as above.
unsafe impl ForeignAbi for nk_ntabi::ex::WORK_QUEUE_ITEM {}
// SAFETY: as above.
unsafe impl ForeignAbi for nk_ntabi::ex::ERESOURCE {}
// SAFETY: as above.
unsafe impl ForeignAbi for nk_ntabi::ex::EX_RUNDOWN_REF {}
// SAFETY: plain byte array prefix (e.g. embedded EPROCESS/ETHREAD/KPCR bytes).
unsafe impl<const N: usize> ForeignAbi for [u8; N] {}

/// Wrapper around a driver-visible struct or byte prefix embedded inside a
/// kernel object body (such as `KEVENT`, `ERESOURCE`, `WORK_QUEUE_ITEM`, or
/// other driver-visible prefixes).
///
/// Wrapping the driver-visible storage in `UnsafeCell` ensures that holding a
/// shared Rust reference (`&Body`) to the outer object does not claim
/// immutability over bytes that Windows drivers may write concurrently
/// (`doc/UNSAFE.md` Rule 3). The storage itself is accessed exclusively through
/// raw pointers via [`Opaque::as_ptr`], and [`core::marker::PhantomPinned`] makes
/// `Opaque<T>` `!Unpin` so pinned values whose addresses escape to drivers
/// cannot be silently moved.
#[repr(C)]
pub(crate) struct Opaque<T> {
    inner: UnsafeCell<T>,
    _pinned: core::marker::PhantomPinned,
}

// SAFETY: `Opaque<T>` never hands out `&T` or `&mut T`; `T: ForeignAbi` restricts
// sharing to foreign-ABI C structs and byte arrays accessed via raw pointers under
// explicit synchronization or driver-ABI rules.
unsafe impl<T: ForeignAbi> Send for Opaque<T> {}
// SAFETY: as above.
unsafe impl<T: ForeignAbi> Sync for Opaque<T> {}

impl<T> Opaque<T> {
    /// Wrap an initial value.
    pub(crate) const fn new(value: T) -> Self {
        Self {
            inner: UnsafeCell::new(value),
            _pinned: core::marker::PhantomPinned,
        }
    }

    /// Raw mutable pointer to the wrapped driver-visible bytes.
    #[inline(always)]
    pub(crate) const fn as_ptr(&self) -> *mut T {
        self.inner.get()
    }
}

impl<T: ForeignAbi> Opaque<T> {
    /// Construct a zeroed `Opaque<T>` placeholder for in-place initialization
    /// inside [`InitSlot::write_pinned`].
    pub(crate) const fn zeroed() -> Self {
        #[expect(
            clippy::disallowed_methods,
            reason = "central ForeignAbi zeroed constructor for Opaque<T>"
        )]
        // SAFETY: `ForeignAbi` guarantees all-zero bit patterns are valid for `T`.
        Self::new(unsafe { core::mem::zeroed() })
    }
}

/// One pointer reference to an object, owned: given up when this is
/// dropped, however the holder leaves, unless [`ObRef::into_raw`] or
/// [`ObRef::into_typed_raw`] hands it on first (to a handle, a driver, a
/// table that keeps it).
///
/// When created by a namespace lookup (`new_name_pinned`), also carries a
/// lookup pin in `OBJECT_HEADER_NAME_INFO.Reserved` that prevents a
/// concurrent last-handle close from stripping a temporary object's name
/// before the caller opens its handle.
///
/// # Invariants
/// - `body` is a non-null, live OB object body whose `OBJECT_HEADER.PointerCount`
///   includes one owned `+1` reference belonging to this `ObRef<T>`.
/// - When `T` is a concrete `TypedBody`, the object's `OBJECT_HEADER.Type`
///   matches `T::TYPE`, and for `T: SafeBody` the body is initialized and `Sync`.
/// - When `name_pin` is `true`, `OBJECT_HEADER_NAME_INFO.Reserved` holds one
///   owned lookup pin paired with `Drop`.
pub(crate) struct ObRef<T = Untyped> {
    body: *mut u8,
    name_pin: bool,
    _marker: core::marker::PhantomData<*const T>,
}

mod ob_ref_sealed {
    pub(crate) trait ObRefBody {}
    impl ObRefBody for super::Untyped {}
    impl<T: super::TypedBody> ObRefBody for T {}
}

// SAFETY: `ObRef<T>` owns an atomic OB reference count. For `Untyped` and
// non-`SafeBody` `TypedBody` types (driver-visible C structs), `ObRef` does not
// implement `Deref` and exposes only pointer identity, `downcast` (checking
// `T::TYPE`), and atomic refcount operations. For `T: SafeBody`, `SafeBody:
// Send + Sync` guarantees both cross-thread `&T` (`Deref`) and dropping `T` on
// any thread are sound; final deletion defers to PASSIVE_LEVEL when needed.
unsafe impl<T: ob_ref_sealed::ObRefBody> Send for ObRef<T> {}
// SAFETY: as above.
unsafe impl<T: ob_ref_sealed::ObRefBody> Sync for ObRef<T> {}

/// Associates a Rust body type `Self` with its single OB [`ObjectType`].
///
/// This trait establishes type identity only (L1): it does **not** grant
/// `&Self` via `Deref`. Both NK-private bodies (`TokenBody`, `Section`, ...)
/// and driver-visible bodies (`FILE_OBJECT`, `DEVICE_OBJECT`, `KEVENT`,
/// `Process`, `Thread`) implement `TypedBody` so `ObRef<T>` and typed handle
/// lookup can preserve their types without violating `doc/UNSAFE.md` Rule 3.
///
/// # Safety
/// Every live OB object whose header names `Self::TYPE` has a body whose
/// initial layout matches `Self` (at offset 0, suitably aligned for `Self`,
/// and at least `size_of::<Self>()` bytes).
pub(crate) unsafe trait TypedBody {
    const TYPE: &'static ObjectType;
}

/// Marks a [`TypedBody`] as sound to borrow through a shared reference `&Self`
/// (`Deref<Target = Self>` on `ObRef<Self>`) and drop on whichever thread
/// releases the last reference.
///
/// Driver-visible bodies (`FILE_OBJECT`, `DEVICE_OBJECT`, `KEVENT`, ...) must
/// **never** implement `SafeBody`.
///
/// # Safety
/// Every live object whose header names `Self::TYPE` holds a valid,
/// initialized `Self` for the lifetime of any pointer reference, all
/// post-creation mutation occurs through interior mutability (`Sync`), and
/// dropping `Self` on any thread is sound (`Send`).
pub(crate) unsafe trait SafeBody: TypedBody + Send + Sync {}

impl ObRef {
    /// Take ownership of a reference the caller holds.
    ///
    /// # Safety
    /// `body` is a live object from [`create`] and the caller owns one
    /// of its references, which this now owns.
    pub(crate) unsafe fn adopt(body: *mut u8) -> Self {
        Self {
            body,
            name_pin: false,
            _marker: core::marker::PhantomData,
        }
    }

    /// Take a new reference to `body`.
    ///
    /// # Safety
    /// As [`reference`].
    pub(crate) unsafe fn new(body: *mut u8) -> Self {
        // SAFETY: per the contract.
        unsafe { reference(body) };
        Self {
            body,
            name_pin: false,
            _marker: core::marker::PhantomData,
        }
    }

    /// Take a new reference to `body` and pin its namespace entry against
    /// concurrent temporary-name deletion until this `ObRef` is consumed or
    /// dropped. Caller must hold `NAMESPACE` read or write lock.
    ///
    /// # Safety
    /// As [`reference`], with `NAMESPACE` held.
    pub(super) unsafe fn new_name_pinned(body: *mut u8) -> Self {
        // SAFETY: `body` is a live named object held under `NAMESPACE`.
        unsafe { reference(body) };
        // SAFETY: `body` is a live named object held under `NAMESPACE`.
        let name_pin = unsafe { name_pin_op(body, NamePinOp::Pin) };
        Self {
            body,
            name_pin,
            _marker: core::marker::PhantomData,
        }
    }

    /// Take a new reference to `body` only if its pointer count is still
    /// greater than zero (atomic CAS, preventing resurrection during teardown).
    ///
    /// # Safety
    /// `body` points to an object whose memory has not yet been freed.
    pub(crate) unsafe fn try_new(body: *mut u8) -> Option<Self> {
        // SAFETY: per the contract.
        let count = unsafe { pointer_count(body) };
        let mut cur = count.load(Ordering::Acquire);
        loop {
            if cur <= 0 {
                return None;
            }
            match count.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        body,
                        name_pin: false,
                        _marker: core::marker::PhantomData,
                    });
                }
                Err(next) => cur = next,
            }
        }
    }

    /// The object's body, as the structure it is.
    pub(crate) fn cast<T>(&self) -> *mut T {
        self.body.cast()
    }

    /// Whether this object currently has a namespace entry.
    pub(in crate::object) fn has_name(&self) -> bool {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe { has_name(self.body) }
    }

    /// The object's header flags (`OB_FLAG_*`), as they are now.
    pub(in crate::object) fn flags(&self) -> u8 {
        // SAFETY: `self` owns a live OB reference to `self.body`, whose
        // header's flags are read and written atomically.
        unsafe { (*header!(self.body)).Flags.load(Ordering::Acquire) }
    }

    /// Set or clear the object's `OB_FLAG_PERMANENT` bit.
    pub(in crate::object) fn set_permanent(&self, permanent: bool) {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe { set_permanent(self.body, permanent) };
    }

    /// Clear `OB_FLAG_PERMANENT` and remove the object's name if no handles
    /// remain open to it.
    pub(in crate::object) fn make_temporary(&self) {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe { super::make_temporary(self.body) };
    }

    /// Evaluate access checks on this object with optional previously-granted
    /// rights.
    pub(in crate::object) fn check_access_with_prev(
        &self,
        desired: u32,
        previously_granted: u32,
        mode: crate::syscall::capture::PreviousMode,
        force_access_check: bool,
    ) -> Result<u32, NTSTATUS> {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe {
            super::check_access_with_prev(
                self.body,
                desired,
                previously_granted,
                mode,
                force_access_check,
            )
        }
    }

    /// Open a handle to this object in `child` at fixed handle table `index`.
    pub(in crate::object) fn open_in_at(
        &self,
        child: &crate::process::process::Process,
        index: usize,
        granted: u32,
        attrs: nk_object::handles::Attributes,
    ) -> Result<u64, NTSTATUS> {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe {
            super::handle::open_in_at(
                core::ptr::from_ref(child).cast_mut(),
                index,
                self.body,
                granted,
                attrs,
            )
        }
    }

    /// Recover the body type by checking the object header's [`ObjectType`]
    /// once. Returns `Err(self)` unchanged if the header does not match.
    pub(crate) fn downcast<T: TypedBody>(self) -> Result<ObRef<T>, ObRef> {
        if self.is(T::TYPE) {
            let this = core::mem::ManuallyDrop::new(self);
            Ok(ObRef {
                body: this.body,
                name_pin: this.name_pin,
                _marker: core::marker::PhantomData,
            })
        } else {
            Err(self)
        }
    }

    /// Hand the reference on: it is the caller's to give up.
    pub(crate) fn into_raw(self) -> *mut u8 {
        self.take_raw_body()
    }
}

impl<T> ObRef<T> {
    /// Opaque body address key (never dereferenced directly; used for identity
    /// comparisons, tracking tables, and trace keys).
    #[inline(always)]
    pub(crate) fn addr(&self) -> usize {
        self.body.addr()
    }

    /// True if two references point to the same underlying OB object.
    #[inline(always)]
    pub(crate) fn ptr_eq<U>(&self, other: &ObRef<U>) -> bool {
        core::ptr::eq(self.body, other.body)
    }

    /// The object's [`ObjectType`].
    pub(crate) fn object_type(&self) -> &'static ObjectType {
        // SAFETY: the reference this owns keeps the object, and its
        // header, alive.
        unsafe { type_of(self.body) }
    }

    /// Whether the object is of the type `ty`.
    pub(crate) fn is(&self, ty: &ObjectType) -> bool {
        core::ptr::eq(self.object_type(), ty)
    }

    /// Query the object's canonical NT namespace path, if it has one.
    pub(crate) fn query_name(&self) -> Option<alloc::vec::Vec<u16>> {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe { super::query_name(self.body) }
    }

    /// Perform an OB access check against this object's security descriptor.
    pub(crate) fn check_access(
        &self,
        desired: u32,
        mode: crate::syscall::capture::PreviousMode,
        force_access_check: bool,
    ) -> Result<u32, NTSTATUS> {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe { super::check_access(self.body, desired, mode, force_access_check) }
    }

    /// Replace this object's security descriptor with a self-relative copy of `sd`.
    pub(crate) fn set_security(&self, sd: &[u8]) -> bool {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe { super::security::set(self.body, sd) }
    }

    /// Query this object's security descriptor through `proc` (`SecurityProcedure`).
    pub(crate) fn query_security_via_procedure(
        &self,
        proc: DriverFn<nk_ntabi::ob::OB_SECURITY_METHOD>,
        security_information: u32,
    ) -> Result<Option<alloc::vec::Vec<u8>>, NTSTATUS> {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe { super::security::query_via_procedure(self.body, proc, security_information) }
    }

    /// Return the embedded `DISPATCHER_HEADER` (as `*mut c_void`) if this
    /// object's type is waitable.
    pub(crate) fn waitable_dispatcher(&self) -> Option<*mut c_void> {
        let ty = self.object_type();
        // SAFETY: `self` owns a live OB reference of `ty`.
        unsafe { super::event::waitable_dispatcher(self.body, ty) }
    }

    /// Borrow a counted reference to this object's security descriptor, if set.
    pub(crate) fn security_descriptor(&self) -> Option<super::security::SdRef> {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe { super::security::SdRef::get(self.body) }
    }

    /// Current OB handle count of this object.
    pub(crate) fn handle_count(&self) -> i64 {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe { handle_count(self.body) }.load(Ordering::Acquire)
    }

    /// Current OB pointer reference count of this object.
    pub(crate) fn pointer_count(&self) -> i64 {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe { pointer_count(self.body) }.load(Ordering::Acquire)
    }

    /// Increment `HandleCount` by 1 and return the post-increment count.
    pub(in crate::object) fn increment_handle_count(&self) -> u32 {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        let next = unsafe { handle_count(self.body) }
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        u32::try_from(next.max(0)).unwrap_or(u32::MAX)
    }

    /// Decrement `HandleCount` by 1 and return `(previous_count, needs_name_check)`.
    pub(in crate::object) fn decrement_handle_count(&self) -> (usize, bool) {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        let prev = unsafe { handle_count(self.body) }.fetch_sub(1, Ordering::AcqRel);
        let was = usize::try_from(prev).unwrap_or(0);
        // SAFETY: `self` owns a live OB reference to `self.body`.
        // True of a directory made with no name too, which may be a
        // private namespace's and ends with its last handle.
        let named = unsafe { has_name_info(self.body) };
        (was, was == 1 && named)
    }

    /// Run deferred temporary-object namespace cleanup on this live referenced object.
    pub(in crate::object) fn check_deferred_name_delete(&self) {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe { super::check_deferred_name_delete(self.body) };
    }

    /// Open a handle to this object with explicit attributes, table choice,
    /// and open reason (`0 = ObCreateHandle`, `1 = ObOpenHandle`).
    pub(crate) fn open_handle_with_reason(
        &self,
        access: u32,
        attrs: nk_object::handles::Attributes,
        kernel_handle: bool,
        open_reason: u32,
    ) -> Result<u64, NTSTATUS> {
        // SAFETY: `self` owns a live OB reference to `self.body`.
        unsafe {
            super::handle::open_with_reason(self.body, access, attrs, kernel_handle, open_reason)
        }
    }
}

impl ObRef<DirectoryBody> {
    /// Snapshot the entries of this namespace directory object.
    pub(crate) fn list_entries(&self) -> Result<alloc::vec::Vec<super::DirectoryEntry>, NTSTATUS> {
        super::list_directory(self)
    }
}

impl<T: TypedBody> ObRef<T> {
    /// Take ownership of an existing pointer reference to a typed object.
    ///
    /// # Safety
    /// `body` is a live object of `T::TYPE` from [`create`] and the caller
    /// owns one of its references, which this now owns.
    pub(crate) unsafe fn adopt_typed(body: *mut T) -> Self {
        Self {
            body: body.cast(),
            name_pin: false,
            _marker: core::marker::PhantomData,
        }
    }

    /// Take a new pointer reference to a typed object.
    ///
    /// # Safety
    /// `body` is a live object of `T::TYPE` whose pointer count is non-zero.
    pub(crate) unsafe fn new_typed(body: *mut T) -> Self {
        // SAFETY: `body` is a live `T::TYPE` object with non-zero pointer count.
        unsafe { reference(body.cast()) };
        Self {
            body: body.cast(),
            name_pin: false,
            _marker: core::marker::PhantomData,
        }
    }

    /// Try to take a new pointer reference to a typed object without
    /// resurrecting a zero-count object during teardown.
    ///
    /// # Safety
    /// `body` points to an object of `T::TYPE` whose memory has not yet been freed.
    pub(crate) unsafe fn try_new_typed(body: *mut T) -> Option<Self> {
        // SAFETY: `body` is a live/unfreed `T::TYPE` allocation.
        let untyped = unsafe { ObRef::try_new(body.cast()) }?;
        Some(ObRef {
            body: untyped.into_raw(),
            name_pin: false,
            _marker: core::marker::PhantomData,
        })
    }

    /// Raw typed pointer to the object's body.
    #[inline(always)]
    pub(crate) fn as_ptr(&self) -> *mut T {
        self.body.cast()
    }

    /// Hand the owned reference on as a typed raw pointer.
    #[inline(always)]
    pub(crate) fn into_typed_raw(self) -> *mut T {
        self.take_raw_body().cast()
    }

    /// Erase the body type while preserving the owned reference.
    #[inline(always)]
    pub(crate) fn into_untyped(self) -> ObRef {
        let this = core::mem::ManuallyDrop::new(self);
        ObRef {
            body: this.body,
            name_pin: this.name_pin,
            _marker: core::marker::PhantomData,
        }
    }
}

impl<T> ObRef<T> {
    fn take_raw_body(self) -> *mut u8 {
        let this = core::mem::ManuallyDrop::new(self);
        if this.name_pin {
            // SAFETY: `this.body` is kept alive by the reference being handed out.
            if unsafe { name_pin_op(this.body, NamePinOp::Unpin) } {
                // SAFETY: `this.body` is kept alive by the reference being handed out.
                unsafe { super::check_deferred_name_delete(this.body) };
            }
        }
        this.body
    }

    /// Increment the object's reference count and return another owned handle.
    pub(crate) fn clone_ref(&self) -> Self {
        // SAFETY: `self` owns a live reference, so `pointer_count >= 1`.
        unsafe { reference(self.body) };
        Self {
            body: self.body,
            name_pin: false,
            _marker: core::marker::PhantomData,
        }
    }
}

impl<T> Clone for ObRef<T> {
    fn clone(&self) -> Self {
        self.clone_ref()
    }
}

/// Declares that `Self`'s OB delete procedure acquires the lock guarding `L`
/// and unlinks/drops every [`Weak<Self, L>`] before freeing `Self`.
///
/// # Safety
/// Implementors must guarantee that for any [`Weak<Self, L>`] minted under a
/// [`nk_kcore::LockWitness<'_, L>`] with identity `lock_id`, `Self::TYPE`'s delete
/// procedure acquires that exact lock instance (`lock_id`) and removes/drops
/// the weak entry before returning (preventing the object's pool block from
/// being freed while any holder possesses a witness for `lock_id`).
pub(crate) unsafe trait WeakGuarded<L>: TypedBody {}

/// Non-owning weak reference to an OB object of type `T`, guarded against
/// use-after-free by lock family `L` (and verified against the exact lock
/// instance `lock_id`).
///
/// # Invariants
/// - `ptr` is a non-null pointer to an OB object of `T::TYPE` minted from a
///   live [`ObRef<T>`] under the lock instance `lock_id`.
/// - By [`WeakGuarded<L>`], `T::TYPE`'s delete procedure acquires lock
///   `lock_id` and removes/drops this weak entry from its registry before
///   freeing `ptr`. `Weak` is `Copy` so inline fixed-slot registries (such as
///   `PspCidTable`) can store and compact entries by value, while upgrading is
///   `unsafe` and requires both a live [`nk_kcore::LockWitness<L>`] matching
///   `lock_id` and residency in that guarded registry.
pub(crate) struct Weak<T: TypedBody, L> {
    ptr: core::ptr::NonNull<T>,
    lock_id: usize,
    _marker: core::marker::PhantomData<fn() -> L>,
}

// SAFETY: `Weak<T, L>` never dereferences `ptr` without a matching
// `LockWitness<'_, L>` in `unsafe fn upgrade`, and `ObRef::try_new_typed`
// uses atomic refcount CAS.
unsafe impl<T: TypedBody, L> Send for Weak<T, L> {}
// SAFETY: as above.
unsafe impl<T: TypedBody, L> Sync for Weak<T, L> {}

impl<T: TypedBody, L> Clone for Weak<T, L> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: TypedBody, L> Copy for Weak<T, L> {}

impl<T: TypedBody, L> PartialEq for Weak<T, L> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.ptr == other.ptr && self.lock_id == other.lock_id
    }
}

impl<T: TypedBody, L> Eq for Weak<T, L> {}

impl<T: WeakGuarded<L>, L> Weak<T, L> {
    /// Mint a weak reference to `obj` bound to the lock instance held by `witness`.
    #[inline]
    pub(crate) fn new(obj: &ObRef<T>, witness: nk_kcore::LockWitness<'_, L>) -> Self {
        let ptr = core::ptr::NonNull::new(obj.as_ptr()).expect("ObRef body is non-null");
        Self {
            ptr,
            lock_id: witness.lock_id(),
            _marker: core::marker::PhantomData,
        }
    }

    /// Attempt to upgrade to a strong [`ObRef<T>`] while holding the guarding
    /// lock instance proved by `witness`. Returns `None` if teardown already
    /// dropped `PointerCount` to 0.
    ///
    /// Callers must drop any returned `ObRef<T>` only **after** releasing the
    /// lock if `T`'s delete procedure acquires that same lock.
    ///
    /// # Safety
    /// - `self` must have been minted for the exact lock instance whose
    ///   `T::TYPE` delete procedure acquires `lock_id` and unlinks it (not a
    ///   foreign per-instance lock of the same family `L`).
    /// - `self` must still reside in that unlinked registry (never removed and
    ///   retained across a lock release) under the current hold of `witness`.
    #[inline]
    pub(crate) unsafe fn upgrade(&self, witness: nk_kcore::LockWitness<'_, L>) -> Option<ObRef<T>> {
        assert_eq!(
            self.lock_id,
            witness.lock_id(),
            "ob::Weak::upgrade called with witness from a different lock instance"
        );
        // SAFETY: caller guarantees `self` resides in the registry unlinked by
        // `T::TYPE`'s delete procedure under lock `self.lock_id`; `witness`
        // proves that exact lock is held now, so `self.ptr` is still allocated.
        unsafe { ObRef::try_new_typed(self.ptr.as_ptr()) }
    }
}

impl<T: TypedBody, L> Weak<T, L> {
    /// Numeric address of the target object body (opaque key for sorting/lookup).
    #[inline]
    pub(crate) fn ptr_addr(&self) -> usize {
        self.ptr.addr().get()
    }

    /// True if this weak reference names the object body at `addr`.
    #[inline]
    pub(crate) fn matches_addr(&self, addr: usize) -> bool {
        self.ptr_addr() == addr
    }
}

impl<T: SafeBody> ObRef<T> {
    /// Lock-free verification that `ptr` is a live OB-allocated object of type
    /// `T::TYPE`, returning `&'a T`. Returns `None` if null, unaligned,
    /// freed, or of a different object type.
    ///
    /// # Safety
    /// The caller must hold a reference keeping the object alive for `'a`.
    pub(crate) unsafe fn borrow_verified<'a>(ptr: *const T) -> Option<&'a T> {
        let body = ptr.cast_mut().cast::<u8>();
        // SAFETY: caller holds a reference keeping `ptr` alive for `'a`;
        // `verified_block_of_type` checks alignment, direct-map RAM, and the
        // authenticated OB header tag.
        unsafe { verified_block_of_type(body, T::TYPE) }?;
        // SAFETY: `verified_block_of_type` confirmed a live OB header at `body`;
        // `pointer_count > 0` rejects objects already in their `DeleteProcedure`.
        if unsafe { pointer_count(body) }.load(Ordering::Acquire) <= 0 {
            return None;
        }
        // SAFETY: `T: SafeBody` is live, initialized, and pinned for `'a`.
        Some(unsafe { &*ptr })
    }
}

impl<T: SafeBody> core::ops::Deref for ObRef<T> {
    type Target = T;

    #[inline(always)]
    fn deref(&self) -> &T {
        // SAFETY: `ObRef<T>` is only constructed for live `T::TYPE` objects;
        // `SafeBody` guarantees a live, initialized, `Sync` `T` at the body
        // for the lifetime of this reference.
        unsafe { &*self.body.cast::<T>() }
    }
}

impl<T> Drop for ObRef<T> {
    fn drop(&mut self) {
        if self.name_pin {
            // SAFETY: release any lookup pin while `self` still holds its OB reference.
            if unsafe { name_pin_op(self.body, NamePinOp::Unpin) } {
                // SAFETY: `self` still holds a live OB reference to `self.body`.
                unsafe { super::check_deferred_name_delete(self.body) };
            }
        }
        // SAFETY: drops the OB reference owned by `self`.
        unsafe { dereference(self.body) };
    }
}

/// Typed static descriptor binding an [`ObjectType`] directly to its
/// [`SafeBody`] type `T`.
///
/// Registering through `Kind<T>::register` automatically installs
/// [`drop_body::<T>`] when no custom delete procedure is provided and marks the
/// type NK-private so `ObCreateObject` refuses foreign allocations.
pub(crate) struct Kind<T: SafeBody> {
    ty: &'static ObjectType,
    _body: core::marker::PhantomData<fn() -> T>,
}

impl<T: SafeBody> Kind<T> {
    /// Bind the static [`ObjectType`] associated with `T`.
    pub(crate) const fn new() -> Self {
        Self {
            ty: T::TYPE,
            _body: core::marker::PhantomData,
        }
    }

    /// Register a [`SafeBody`] type that needs no `OBJECT_TYPE` procedure
    /// callbacks (and has no `Drop` glue), marking it NK-private and
    /// `SafeBody`-only in `TYPE_META` without touching `OBJECT_TYPE.TypeInfo`.
    pub(crate) fn register_plain(&self) {
        const {
            assert!(
                !core::mem::needs_drop::<T>(),
                "register_plain is only for SafeBody types without Drop glue; use Kind::register"
            );
        }
        self.ty.init_meta(TypeMeta {
            own_front: 0,
            nk_private: true,
            safe_body: true,
            delete_at_dispatch: false,
        });
    }

    /// Register `T`'s procedures during single-threaded early boot.
    ///
    /// Automatically installs [`drop_body::<T>`] when `procs.delete` is `None`
    /// and `T` needs drop, marks the type NK-private so `ObCreateObject`
    /// refuses foreign allocations, and marks it as a registered [`SafeBody`]
    /// so raw [`create`] / [`create_named`] cannot construct it.
    ///
    /// # Safety
    /// Must be called once during single-threaded early boot before any
    /// concurrent object creation or lookup on this type.
    pub(crate) unsafe fn register(&self, mut procs: TypeProcedures) {
        if procs.delete.is_none() && core::mem::needs_drop::<T>() {
            procs.delete = Some(drop_body::<T>);
        }
        self.ty.init_meta(TypeMeta {
            own_front: procs.own_front,
            nk_private: true,
            safe_body: true,
            delete_at_dispatch: procs.delete_at_dispatch,
        });
        // SAFETY: per caller contract.
        unsafe { self.ty.install_procedures(procs) };
    }
}

/// Tracks `ERESOURCE` fields initialized inside [`InitSlot::write_pinned`] so
/// they are deleted via `ExDeleteResourceLite` if `pin_init` returns `Err`.
struct InitResources {
    ptrs: core::cell::Cell<[Option<core::ptr::NonNull<nk_ntabi::ex::ERESOURCE>>; 4]>,
    len: core::cell::Cell<usize>,
}

impl InitResources {
    const fn new() -> Self {
        Self {
            ptrs: core::cell::Cell::new([None; 4]),
            len: core::cell::Cell::new(0),
        }
    }
}

/// Exclusive pre-publication handle to a [`SafeBody`] already placed at its
/// final pinned OB address inside [`InitSlot::write_pinned`].
///
/// Because the OB header authentication tag is not published until `write_pinned`
/// returns `Ok`, no other thread can observe this body yet; address-sensitive
/// `Opaque<C>` initializers therefore cannot race with or clobber a live object.
pub(crate) struct Pinned<'a, T: SafeBody> {
    inner: &'a T,
    resources: &'a InitResources,
}

impl<'a, T: SafeBody> Pinned<'a, T> {
    /// Borrow the placed body at its final pinned OB address.
    #[inline(always)]
    pub(crate) fn get(&self) -> &T {
        self.inner
    }

    fn field_ptr<U>(&self, field: &Opaque<U>) -> *mut U {
        let base = core::ptr::from_ref(self.inner).addr();
        let ptr = field.as_ptr();
        let addr = ptr.addr();
        assert!(
            addr >= base && addr.saturating_add(size_of::<U>()) <= base + size_of::<T>(),
            "Pinned::init_* field must reside inside the unpublished SafeBody slot"
        );
        ptr
    }

    /// Initialize an embedded `Opaque<KEVENT>` at its final pinned OB address.
    pub(crate) fn init_event(
        &self,
        field: impl FnOnce(&T) -> &Opaque<nk_ntabi::ke::KEVENT>,
        kind: u32,
        state: u8,
    ) {
        let ev = self.field_ptr(field(self.inner));
        let kind = if kind == 0 {
            crate::kcore::EventKind::Notification
        } else {
            crate::kcore::EventKind::Synchronization
        };
        // SAFETY: `ev` lies inside the unpublished, pinned OB slot.
        unsafe { crate::kcore::wait::init_event_raw(ev, kind, state != 0) };
    }

    /// Initialize an embedded `Opaque<LIST_ENTRY>` as an empty self-linked list
    /// head at its final pinned OB address.
    pub(crate) fn init_list_head(
        &self,
        field: impl FnOnce(&T) -> &Opaque<nk_ntabi::ke::LIST_ENTRY>,
    ) {
        let head = self.field_ptr(field(self.inner));
        // SAFETY: `head` lies inside the unpublished, pinned OB slot.
        unsafe {
            head.write(nk_ntabi::ke::LIST_ENTRY {
                Flink: head,
                Blink: head,
            });
        }
    }

    /// Initialize an embedded `Opaque<ERESOURCE>` at its final pinned OB address.
    ///
    /// If the surrounding [`InitSlot::write_pinned`] closure subsequently returns
    /// `Err`, the initialized `ERESOURCE` is automatically unlinked/cleaned up
    /// via `ExDeleteResourceLite` before the unpublished OB block is freed.
    pub(crate) fn init_resource(
        &self,
        field: impl FnOnce(&T) -> &Opaque<nk_ntabi::ex::ERESOURCE>,
    ) -> NTSTATUS {
        let res = self.field_ptr(field(self.inner));
        // SAFETY: `res` lies inside the unpublished, pinned OB slot.
        let flink = unsafe { (*res).SystemResourcesList.Flink };
        assert!(
            flink.is_null(),
            "Pinned::init_resource called twice on the same ERESOURCE"
        );
        // SAFETY: `res` lies inside the unpublished, pinned OB slot and is not yet linked.
        let st = crate::executive::resource::init(unsafe {
            &mut *res.cast::<core::mem::MaybeUninit<nk_ntabi::ex::ERESOURCE>>()
        });
        if st == STATUS_SUCCESS
            && let Some(nn) = core::ptr::NonNull::new(res)
        {
            let idx = self.resources.len.get();
            assert!(
                idx < 4,
                "Pinned::init_resource supports at most 4 ERESOURCE fields per SafeBody"
            );
            let mut ptrs = self.resources.ptrs.get();
            ptrs[idx] = Some(nn);
            self.resources.ptrs.set(ptrs);
            self.resources.len.set(idx + 1);
        }
        st
    }

    /// Initialize an embedded `Opaque<KTIMER2>` at its final pinned OB address.
    pub(crate) fn init_timer2(
        &self,
        field: impl FnOnce(&T) -> &Opaque<nk_ntabi::ke::KTIMER2>,
        attrs: u32,
    ) {
        let t = self.field_ptr(field(self.inner));
        // SAFETY: `t` lies inside the unpublished, pinned OB slot.
        unsafe {
            crate::kcore::timer2::initialize(
                t,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                attrs,
            );
        }
    }
}

/// Uninitialized pinned OB body slot passed to [`ObInit::init`].
pub(crate) struct InitSlot<'a, T: SafeBody> {
    slot: &'a mut core::mem::MaybeUninit<T>,
}

/// Witness proving `T` has been fully initialized in place inside its OB slot
/// before the header authentication tag is published.
///
/// Dropping an unconsumed `Initialized` witness (e.g. if an initializer returns
/// `Err` after writing `slot`) drops the placed `T` automatically so owned
/// resources cannot leak before `free_uninitialized`.
pub(crate) struct Initialized<'a, T: SafeBody> {
    slot: Option<&'a mut core::mem::MaybeUninit<T>>,
}

impl<T: SafeBody> Initialized<'_, T> {
    fn disarm(mut self) {
        self.slot = None;
    }
}

impl<T: SafeBody> Drop for Initialized<'_, T> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            // SAFETY: `Initialized` is only constructed right after `slot.write(...)`.
            unsafe { slot.assume_init_drop() };
        }
    }
}

impl<'a, T: SafeBody> InitSlot<'a, T> {
    /// Write a pure-Rust `Unpin` body directly into the OB slot.
    ///
    /// Bodies carrying [`Opaque<C>`] (`!Unpin`) cannot call this method and
    /// must use [`Self::write_pinned`] so self-referential C fields are
    /// initialized at their final pinned address.
    pub(crate) fn write(self, value: T) -> Initialized<'a, T>
    where
        T: Unpin,
    {
        self.slot.write(value);
        Initialized {
            slot: Some(self.slot),
        }
    }

    /// Place `value` (with zeroed/unlinked [`Opaque<C>`] placeholders) at its
    /// final pinned OB address, then invoke `pin_init` before the OB header
    /// authentication tag is published.
    ///
    /// If `pin_init` returns `Err(e)`, the placed `T` is dropped before the
    /// unpublished OB block is freed.
    pub(crate) fn write_pinned<E>(
        self,
        value: T,
        pin_init: impl FnOnce(Pinned<'_, T>) -> Result<(), E>,
    ) -> Result<Initialized<'a, T>, E> {
        let placed: &T = self.slot.write(value);
        let resources = InitResources::new();
        match pin_init(Pinned {
            inner: placed,
            resources: &resources,
        }) {
            Ok(()) => Ok(Initialized {
                slot: Some(self.slot),
            }),
            Err(err) => {
                let ptrs = resources.ptrs.get();
                let len = resources.len.get();
                for res in ptrs[..len].iter().rev().flatten() {
                    // SAFETY: `res` was initialized by `Pinned::init_resource` in this unpublished slot.
                    let _ = unsafe { crate::executive::resource::delete(res.as_ptr()) };
                }
                // SAFETY: `self.slot` was written above and is being cleaned up on `pin_init` error.
                unsafe { self.slot.assume_init_drop() };
                Err(err)
            }
        }
    }
}

mod sealed {
    pub(crate) trait Sealed {}
}

/// Safe in-place initializer for a [`SafeBody`] object body `T` (sealed to
/// [`InitValue`] and [`InitPinned`]).
pub(crate) trait ObInit<T: SafeBody>: Sized + sealed::Sealed {
    type Error;

    /// Construct `T` directly inside `slot` at its final pinned OB address.
    fn init<'a>(self, slot: InitSlot<'a, T>) -> Result<Initialized<'a, T>, Self::Error>;
}

/// Infallible [`ObInit`] adapter for pure-Rust `Unpin` bodies.
///
/// Rejects `!Unpin` (`Opaque`-bearing) bodies at compile time.
pub(crate) struct InitValue<T: SafeBody + Unpin>(pub T);

impl<T: SafeBody + Unpin> sealed::Sealed for InitValue<T> {}

impl<T: SafeBody + Unpin> ObInit<T> for InitValue<T> {
    type Error = core::convert::Infallible;

    fn init<'a>(self, slot: InitSlot<'a, T>) -> Result<Initialized<'a, T>, Self::Error> {
        Ok(slot.write(self.0))
    }
}

/// In-place [`ObInit`] adapter for pinned (`Opaque`-bearing) bodies: places
/// `value` at its final OB address, then runs `pin_init` before publishing the
/// header authentication tag.
pub(crate) struct InitPinned<T: SafeBody, F, E> {
    value: T,
    pin_init: F,
    _err: core::marker::PhantomData<fn() -> E>,
}

impl<T: SafeBody, F, E> sealed::Sealed for InitPinned<T, F, E> {}

impl<T: SafeBody, F, E> InitPinned<T, F, E>
where
    F: FnOnce(Pinned<'_, T>) -> Result<(), E>,
{
    /// Construct a fallible pinned initializer.
    pub(crate) fn new(value: T, pin_init: F) -> Self {
        Self {
            value,
            pin_init,
            _err: core::marker::PhantomData,
        }
    }
}

impl<T: SafeBody, F> InitPinned<T, F, core::convert::Infallible>
where
    F: FnOnce(Pinned<'_, T>) -> Result<(), core::convert::Infallible>,
{
    /// Construct an infallible pinned initializer.
    pub(crate) fn infallible(value: T, pin_init: F) -> Self {
        Self::new(value, pin_init)
    }
}

impl<T: SafeBody, F, E> ObInit<T> for InitPinned<T, F, E>
where
    F: FnOnce(Pinned<'_, T>) -> Result<(), E>,
{
    type Error = E;

    fn init<'a>(self, slot: InitSlot<'a, T>) -> Result<Initialized<'a, T>, E> {
        slot.write_pinned(self.value, self.pin_init)
    }
}

fn create_in_place_opt<T: SafeBody, I: ObInit<T>>(
    name: Option<&[u16]>,
    init: I,
) -> Result<Option<ObRef<T>>, I::Error> {
    const {
        assert!(
            core::mem::align_of::<T>() <= 16,
            "OB pool allocations are 16-byte aligned"
        );
    }
    assert!(
        T::TYPE.is_safe_body(),
        "SafeBody type must be registered via Kind<T>::register before creation"
    );
    let Some(body) = allocate(T::TYPE, size_of::<T>(), name, false) else {
        return Ok(None);
    };
    let slot_ptr = body.cast::<core::mem::MaybeUninit<T>>();
    // SAFETY: `allocate` returned a fresh, unshared, 16-byte-aligned block of
    // `size_of::<T>()` bytes at its final pinned address.
    let slot = unsafe { &mut *slot_ptr };
    let init_res = init.init(InitSlot { slot });
    match init_res {
        Ok(witness) => {
            // Ownership of the initialized `T` now passes to the published OB object.
            witness.disarm();
            let hdr = header!(body);
            let tag = header_tag(hdr as u64, T::TYPE.index());
            // SAFETY: `Initialized` proves `slot_ptr` now holds a valid `T`;
            // publish the header authentication tag only after body init.
            unsafe { (*hdr).Reserved.store(tag, Ordering::Release) };
            // SAFETY: `body` is a freshly initialized, published `T::TYPE` object with 1 reference.
            Ok(Some(unsafe { ObRef::adopt_typed(body.cast::<T>()) }))
        }
        Err(err) => {
            // SAFETY: `body` was never published (`Reserved` is still 0) and is uniquely owned.
            let blk = unsafe { block(body) };
            // SAFETY: `InitSlot` / `Initialized` dropped any placed value before returning `Err`.
            drop(unsafe { pool::PoolBlock::adopt(blk) });
            Err(err)
        }
    }
}

/// Allocate an unnamed `T::TYPE` object and initialize its body in place via
/// `init` before publishing the header authentication tag and [`ObRef<T>`].
pub(crate) fn try_create_in_place<T: SafeBody, I: ObInit<T>>(
    init: I,
) -> Result<Option<ObRef<T>>, I::Error> {
    create_in_place_opt(None, init)
}

/// Like [`try_create_in_place`], for a named `T::TYPE` object.
pub(crate) fn try_create_named_in_place<T: SafeBody, I: ObInit<T>>(
    name: &[u16],
    init: I,
) -> Result<Option<ObRef<T>>, I::Error> {
    create_in_place_opt(Some(name), init)
}

/// Allocate an unnamed `T::TYPE` object using an infallible [`ObInit`]
/// initializer (such as [`InitValue`] for `Unpin` bodies or
/// [`InitPinned::infallible`] for pinned bodies).
pub(crate) fn create_in_place<T: SafeBody, I: ObInit<T, Error = core::convert::Infallible>>(
    init: I,
) -> Option<ObRef<T>> {
    match try_create_in_place(init) {
        Ok(r) => r,
    }
}

/// Like [`create_in_place`], for a named `T::TYPE` object.
pub(crate) fn create_named_in_place<
    T: SafeBody,
    I: ObInit<T, Error = core::convert::Infallible>,
>(
    name: &[u16],
    init: I,
) -> Option<ObRef<T>> {
    match try_create_named_in_place(name, init) {
        Ok(r) => r,
    }
}

/// Generic `OBJECT_TYPE_INITIALIZER.DeleteProcedure` that runs `drop_in_place`
/// on a [`SafeBody`] body `T` when its last OB reference drops.
///
/// # Safety
/// `body` is a `T::TYPE` object initialized with a valid `T` and has no
/// remaining references.
pub(crate) unsafe extern "C" fn drop_body<T>(body: *mut c_void) {
    // SAFETY: per the contract; exclusive access at final OB teardown.
    unsafe { core::ptr::drop_in_place(body.cast::<T>()) };
}

/// Drop a reference unless it is the last one; says whether it was
/// dropped. For an owner that must give its reference up while it
/// still holds a lock inside the object.
///
/// # Safety
/// As [`dereference`], except that the caller still owns the reference
/// when the answer is `false`.
pub(crate) unsafe fn dereference_unless_last(body: *mut u8) -> bool {
    // SAFETY: per the contract.
    unsafe { pointer_count(body) }
        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count > 1).then(|| count - 1)
        })
        .is_ok()
}

/// Lossless `i64 -> isize` conversion on NK's 64-bit targets.
#[inline]
const fn isize_from_i64(v: i64) -> isize {
    const { assert!(isize::BITS == 64) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NK targets 64-bit platforms exclusively (compile-time asserted)"
    )]
    {
        v as isize
    }
}

/// [`ObfDereferenceObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obfdereferenceobject):
/// what `ObDereferenceObject` compiles to.
///
/// # Safety
/// `object` is an object the caller holds a reference to.
pub(crate) unsafe extern "C" fn ObfDereferenceObject(object: *mut c_void) -> isize {
    // SAFETY: per the contract.
    isize_from_i64(unsafe { dereference(object.cast()) })
}

/// The count a driver's reference left: an object whose last reference
/// has gone is being deleted, and a pointer to it is no reference.
/// Windows stops there too
/// ([`REFERENCE_BY_POINTER`](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x18--reference-by-pointer)).
fn referenced(count: i64) -> isize {
    if count <= 1 {
        crate::debug::bugcheck(format_args!(
            "0x00000018 REFERENCE_BY_POINTER: a reference was taken to an object that had none"
        ));
    }
    isize_from_i64(count)
}

/// [`ObfReferenceObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obfreferenceobject):
/// what `ObReferenceObject` compiles to. Returns the count it made.
///
/// # Safety
/// `object` is an object the caller holds a reference to.
pub(crate) unsafe extern "C" fn ObfReferenceObject(object: *mut c_void) -> isize {
    // SAFETY: per the contract.
    referenced(unsafe { reference(object.cast()) })
}

/// [`ObReferenceObjectByPointer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbypointer):
/// take a reference to an object the caller already has a pointer to,
/// if it is of the type named. As the pinned kernel decides it: an
/// object of another type is `STATUS_OBJECT_TYPE_MISMATCH` for either
/// mode; no type named is accepted for kernel mode only. The desired
/// access is not looked at, as on Windows.
///
/// # Safety
/// `object` is an object the caller holds a reference to; `object_type`
/// is null or what an exported type variable holds.
pub(crate) unsafe extern "C" fn ObReferenceObjectByPointer(
    object: *mut c_void,
    _desired_access: u32,
    object_type: *const ObjectType,
    access_mode: i8,
) -> nk_ntabi::status::NTSTATUS {
    if object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let acceptable = if object_type.is_null() {
        access_mode == nk_ntabi::io::KERNEL_MODE
    } else {
        // SAFETY: caller guarantees `object` is a live referenced OB object.
        core::ptr::eq(unsafe { type_of(object.cast()) }, object_type)
    };
    if !acceptable {
        return nk_ntabi::status::STATUS_OBJECT_TYPE_MISMATCH;
    }
    // SAFETY: caller guarantees `object` is a live referenced OB object.
    referenced(unsafe { reference(object.cast()) });
    nk_ntabi::status::STATUS_SUCCESS
}

/// [`ObfReferenceObjectWithTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obfreferenceobjectwithtag).
/// The tag names the reference for
/// [object reference tracing](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/object-reference-tracing-with-tags),
/// which NK does not do, as Windows does not unless it is turned on:
/// the count is the one count.
///
/// # Safety
/// As [`ObfReferenceObject`].
pub(crate) unsafe extern "C" fn ObfReferenceObjectWithTag(object: *mut c_void, _tag: u32) -> isize {
    // SAFETY: per the contract.
    referenced(unsafe { reference(object.cast()) })
}

/// [`ObfDereferenceObjectWithTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obfdereferenceobjectwithtag):
/// as [`ObfDereferenceObject`]; the tag, as in
/// [`ObfReferenceObjectWithTag`], changes nothing.
///
/// # Safety
/// `object` is an object the caller holds a reference to.
pub(crate) unsafe extern "C" fn ObfDereferenceObjectWithTag(
    object: *mut c_void,
    _tag: u32,
) -> isize {
    // SAFETY: per the contract.
    isize_from_i64(unsafe { dereference(object.cast()) })
}

/// [`ObDereferenceObjectDeferDelete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obdereferenceobjectdeferdelete):
/// drop a reference, deferring deletion to the `PASSIVE_LEVEL` object-reaper
/// worker whenever this drops the final reference.
///
/// # Safety
/// `object` is a live object the caller holds a reference to.
pub(crate) unsafe extern "C" fn ObDereferenceObjectDeferDelete(object: *mut c_void) {
    let body: *mut u8 = object.cast();
    // SAFETY: per the contract.
    let left = unsafe { pointer_count(body) }.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: nothing refers to the object any more; defer its deletion.
        unsafe { defer(body) };
    } else if left < 0 {
        // SAFETY: `body` is an OB object whose header we just read.
        let ty_name = alloc::string::String::from_utf16_lossy(unsafe { type_of(body).name() });
        crate::debug::bugcheck(format_args!(
            "0x00000018 REFERENCE_BY_POINTER: an object was dereferenced more often than referenced \
             (type={ty_name} body={body:#p} left={left})"
        ));
    }
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// A type as a driver holding its address sees it, and an object's
    /// header as Windows 10 writes it.
    /// Temporarily register a static test `ObjectType` with `parse` as its
    /// `ParseProcedure`, run `f`, and remove the slot so zero pool memory is
    /// retained after the test completes.
    pub(crate) fn with_test_parse_type<R>(
        parse: OB_PARSE_METHOD,
        f: impl FnOnce(&'static ObjectType) -> R,
    ) -> R {
        static TEST_NAME: [u16; 14] = wide(b"NkOb1ParseType");
        static TEST_TYPE: ObjectType = ObjectType::new(0, &TEST_NAME, None);
        let _making = MAKING.lock();
        let slot = MADE
            .iter()
            .position(|p| p.load(Ordering::Acquire).is_null())
            .expect("free driver object type slot");
        let index = FIRST_TYPE_INDEX
            + u8::try_from(TYPES.len() + slot).expect("object type index fits in u8");
        let raw = TEST_TYPE.0.get();
        // SAFETY: serialized by `MAKING` during single-threaded selftest.
        unsafe { (*raw).Index = index };
        // SAFETY: serialized by `MAKING` during single-threaded selftest.
        unsafe { (*raw).TypeInfo.ParseProcedure = DriverFn::some(parse) };
        MADE[slot].store(
            core::ptr::from_ref(&TEST_TYPE).cast_mut(),
            Ordering::Release,
        );
        drop(_making);
        let out = f(&TEST_TYPE);
        let _making = MAKING.lock();
        MADE[slot].store(core::ptr::null_mut(), Ordering::Release);
        // SAFETY: no objects of `TEST_TYPE` remain; reset `ParseProcedure`.
        unsafe {
            (*TEST_TYPE.0.get()).TypeInfo.ParseProcedure = DriverFn::NULL;
        }
        out
    }

    /// Every type's initializer, against what Windows 10 19045 reports
    /// for the type of that name (`NtQueryObject`,
    /// `ObjectTypesInformation`, on the test oracle): the generic mapping
    /// (read, write, execute, all), the valid access mask, the attributes
    /// a handle to one may not have, whether one always has a security
    /// descriptor and whether its type counts the handles a process has,
    /// the pool, and what one is charged (paged, nonpaged). Access checks
    /// map generic rights through the mapping, a handle carries no right
    /// outside the mask, and drivers and `NtQueryObject` see all of it.
    pub(crate) fn type_rights_test() -> Result<(), &'static str> {
        /// A type's name, generic mapping, valid access, invalid
        /// attributes, flags, pool and charges.
        type Row = (&'static str, [u32; 4], u32, u32, u16, i32, [u32; 2]);
        #[rustfmt::skip]
        const WINDOWS: [Row; 67] = [
            ("Type", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x000F_0001], 0x001F_0001, 0x100, 0, 512, [0, 304]),
            ("Directory", [0x0002_0003, 0x0002_000C, 0x0002_0003, 0x000F_000F], 0x000F_000F, 0x100, SECURITY_REQUIRED, 1, [88, 344]),
            ("SymbolicLink", [0x0002_0001, 0x0002_0000, 0x0002_0001, 0x000F_0001], 0x000F_FFFF, 0x100, 0, 1, [88, 40]),
            ("Token", [0x0002_001A, 0x0002_01E0, 0x0002_0005, 0x000F_01FF], 0x001F_01FF, 0x100, SECURITY_REQUIRED, 1, [88, 0]),
            ("Job", [0x0002_0004, 0x0002_000B, 0x0012_0000, 0x001F_003F], 0x001F_003F, 0x000, SECURITY_REQUIRED, 512, [0, 1688]),
            ("Process", [0x0002_0410, 0x0002_0BEA, 0x0012_1001, 0x001F_FFFF], 0x001F_FFFF, 0x0B0, SECURITY_REQUIRED, 512, [4096, 2712]),
            ("Thread", [0x0002_0048, 0x0002_0437, 0x0012_1800, 0x001F_FFFF], 0x001F_FFFF, 0x0B0, SECURITY_REQUIRED, 512, [0, 2288]),
            ("Partition", [0x0002_0001, 0x0002_0002, 0x0012_0001, 0x001F_0003], 0x001F_0003, 0x010, SECURITY_REQUIRED, 512, [0, 216]),
            ("UserApcReserve", [0x0002_0001, 0x0002_0002, 0x0002_0000, 0x000F_0003], 0x000F_0003, 0x0B0, 0, 512, [0, 184]),
            ("IoCompletionReserve", [0x0002_0001, 0x0002_0002, 0x0002_0000, 0x000F_0003], 0x000F_0003, 0x0B0, 0, 512, [0, 176]),
            ("ActivityReference", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x001F_0000], 0x001F_0000, 0x192, 0, 1, [96, 0]),
            ("PsSiloContextPaged", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x000F_0000], 0x001F_0000, 0x000, 0, 1, [88, 0]),
            ("PsSiloContextNonPaged", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x000F_0000], 0x001F_0000, 0x000, 0, 512, [0, 88]),
            ("DebugObject", [0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_000F], 0x001F_000F, 0x000, SECURITY_REQUIRED, 512, [0, 88]),
            ("Event", [0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_0003], 0x001F_0003, 0x100, 0, 512, [0, 112]),
            ("Mutant", [0x0002_0001, 0x0002_0000, 0x0012_0000, 0x001F_0001], 0x001F_0001, 0x100, 0, 512, [0, 144]),
            ("Callback", [0x0002_0000, 0x0002_0001, 0x0012_0000, 0x001F_0001], 0x001F_0001, 0x100, 0, 512, [0, 88]),
            ("Semaphore", [0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_0003], 0x001F_0003, 0x100, 0, 512, [0, 120]),
            ("Timer", [0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_0003], 0x001F_0003, 0x100, 0, 512, [0, 416]),
            ("IRTimer", [0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_0003], 0x001F_0003, 0x100, 0, 512, [0, 256]),
            ("Profile", [0x0002_0001, 0x0002_0001, 0x0002_0001, 0x000F_0001], 0x000F_0001, 0x100, 0, 512, [0, 328]),
            ("KeyedEvent", [0x0002_0001, 0x0002_0002, 0x0002_0000, 0x000F_0003], 0x001F_0003, 0x000, 0, 1, [88, 0]),
            ("WindowStation", [0x0002_0303, 0x0002_001C, 0x0002_0060, 0x000F_037F], 0x000F_037F, 0x130, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 512, [0, 240]),
            ("Desktop", [0x0002_0041, 0x0002_00BE, 0x0002_0100, 0x000F_01FF], 0x000F_01FF, 0x130, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 512, [0, 344]),
            ("Composition", [0x0002_0001, 0x0002_0002, 0x0002_0000, 0x000F_0003], 0x000F_0003, 0x130, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 512, [0, 24]),
            ("RawInputManager", [0x0002_0001, 0x0002_0002, 0x0002_0000, 0x000F_0003], 0x000F_0003, 0x130, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 512, [0, 904]),
            ("CoreMessaging", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x000F_0000], 0x000F_0000, 0x130, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 512, [0, 104]),
            ("ActivationObject", [0x0002_0001, 0x0002_0002, 0x0002_0000, 0x000F_0003], 0x000F_0003, 0x130, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 545, [96, 0]),
            ("TpWorkerFactory", [0x0002_0008, 0x0002_0004, 0x0002_0003, 0x000F_00FF], 0x000F_00FF, 0x100, 0, 512, [0, 664]),
            ("Adapter", [0x0012_0089, 0x0012_0116, 0x0012_00A0, 0x001F_01FF], 0x001F_01FF, 0x100, 0, 512, [0, 88]),
            ("Controller", [0x0012_0089, 0x0012_0116, 0x0012_00A0, 0x001F_01FF], 0x001F_01FF, 0x100, 0, 512, [0, 160]),
            ("Device", [0x0012_0089, 0x0012_0116, 0x0012_00A0, 0x001F_01FF], 0x001F_01FF, 0x100, 0, 512, [0, 424]),
            ("Driver", [0x0012_0089, 0x0012_0116, 0x0012_00A0, 0x001F_01FF], 0x001F_01FF, 0x100, 0, 512, [0, 424]),
            ("IoCompletion", [0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_0003], 0x001F_0003, 0x110, 0, 512, [0, 168]),
            ("WaitCompletionPacket", [0x0002_0001, 0x0002_0001, 0x0002_0001, 0x000F_0001], 0x001F_0001, 0x110, 0, 512, [0, 200]),
            ("File", [0x0012_0089, 0x0012_0116, 0x0012_00A0, 0x001F_01FF], 0x001F_01FF, 0x130, MAINTAIN_HANDLE_COUNT, 512, [1024, 384]),
            ("TmTm", [0x0002_0001, 0x0002_001E, 0x0002_0000, 0x000F_003F], 0x000F_003F, 0x100, SECURITY_REQUIRED, 512, [0, 1048]),
            ("TmTx", [0x0012_0001, 0x0012_003E, 0x0012_0018, 0x001F_007F], 0x001F_007F, 0x100, SECURITY_REQUIRED, 512, [0, 816]),
            ("TmRm", [0x0012_0001, 0x0012_007E, 0x0012_005C, 0x001F_007F], 0x001F_007F, 0x100, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 512, [0, 128]),
            ("TmEn", [0x0002_0001, 0x0002_001E, 0x0002_001C, 0x000F_001F], 0x000F_001F, 0x100, SECURITY_REQUIRED, 512, [0, 112]),
            ("Section", [0x0002_0005, 0x0002_0002, 0x0002_0008, 0x000F_001F], 0x001F_001F, 0x100, 0, 1, [152, 0]),
            ("Session", [0x0002_0001, 0x0002_0002, 0x0012_0001, 0x000F_0003], 0x001F_0003, 0x000, SECURITY_REQUIRED, 512, [0, 128]),
            ("Key", [0x0002_0019, 0x0002_0006, 0x0002_0039, 0x000F_003F], 0x001F_003F, 0x030, SECURITY_REQUIRED, 1, [192, 0]),
            ("RegistryTransaction", [0x0012_0001, 0x0012_003E, 0x0012_0018, 0x001F_003F], 0x001F_003F, 0x030, SECURITY_REQUIRED, 1, [112, 0]),
            ("ALPC Port", [0x0002_0001, 0x0001_0001, 0x0000_0000, 0x001F_0001], 0x001F_0001, 0x080, MAINTAIN_HANDLE_COUNT, 512, [0, 608]),
            ("EnergyTracker", [0x0000_0000, 0x0000_0000, 0x0000_0000, 0x0000_0000], 0x001F_0001, 0x192, 0, 1, [728, 0]),
            ("PowerRequest", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x001F_0000], 0x001F_0000, 0x192, MAINTAIN_HANDLE_COUNT, 512, [0, 256]),
            ("WmiGuid", [0x0000_0001, 0x0000_0002, 0x0000_0010, 0x0012_1FFF], 0x001F_1FFF, 0x100, SECURITY_REQUIRED, 512, [0, 256]),
            ("EtwRegistration", [0x0002_000D, 0x0002_0062, 0x0002_1E90, 0x0002_1EFF], 0x0000_0804, 0x100, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 512, [0, 216]),
            ("EtwSessionDemuxEntry", [0x0002_000D, 0x0002_0062, 0x0002_1E90, 0x0002_1EFF], 0x0010_0000, 0x100, MAINTAIN_HANDLE_COUNT, 1, [136, 0]),
            ("EtwConsumer", [0x0002_000D, 0x0002_0062, 0x0002_1E90, 0x0002_1EFF], 0x0000_0400, 0x100, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 512, [0, 264]),
            ("CoverageSampler", [0x0000_0000, 0x0000_0000, 0x0000_0000, 0x0000_0000], 0x001F_0001, 0x192, 0, 1, [1312, 0]),
            ("DmaAdapter", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x001F_0000], 0x001F_0000, 0x100, 0, 512, [0, 88]),
            ("PcwObject", [0x0000_0001, 0x0000_0002, 0x0000_0000, 0x000F_0003], 0x001F_0003, 0x132, 0, 1, [144, 0]),
            ("FilterConnectionPort", [0x0002_0001, 0x0001_0001, 0x0000_0000, 0x001F_0001], 0x001F_0001, 0x100, SECURITY_REQUIRED, 512, [0, 432]),
            ("FilterCommunicationPort", [0x0002_0001, 0x0001_0001, 0x0000_0000, 0x001F_0001], 0x001F_0001, 0x100, 0, 512, [0, 432]),
            ("NdisCmState", [0x0000_0000, 0x0000_0000, 0x0000_0000, 0x0000_0000], 0x001F_003F, 0x000, SECURITY_REQUIRED, 512, [16, 88]),
            ("DxgkSharedResource", [0x0002_0000, 0x0002_0001, 0x0002_0000, 0x000F_0001], 0x001F_0001, 0x100, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 1, [104, 0]),
            ("DxgkSharedKeyedMutexObject", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x001F_0000], 0x001F_0000, 0x100, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 1, [104, 0]),
            ("DxgkSharedSyncObject", [0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_0003], 0x001F_0003, 0x100, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 1, [104, 0]),
            ("DxgkSharedSwapChainObject", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x001F_0000], 0x001F_0000, 0x100, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 1, [104, 0]),
            ("DxgkDisplayManagerObject", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x001F_0000], 0x001F_0000, 0x100, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 1, [104, 0]),
            ("DxgkCurrentDxgThreadObject", [0x0002_0000, 0x0002_0001, 0x0002_0000, 0x000F_0001], 0x001F_0001, 0x100, SECURITY_REQUIRED, 512, [0, 88]),
            ("DxgkSharedProtectedSessionObject", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x001F_0000], 0x001F_0000, 0x100, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 1, [104, 0]),
            ("DxgkSharedBundleObject", [0x0002_0001, 0x0002_0003, 0x0012_0000, 0x001F_0003], 0x001F_0003, 0x100, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 1, [104, 0]),
            ("DxgkCompositionObject", [0x0002_0001, 0x0002_0002, 0x0002_0000, 0x000F_0003], 0x001F_0003, 0x100, SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT, 1, [104, 0]),
            ("VRegConfigurationContext", [0x0002_0000, 0x0002_0000, 0x0002_0000, 0x000F_0000], 0x001F_0000, 0x100, 0, 1, [184, 0]),
        ];
        let mut verdict = Ok(());
        for ty in TYPES {
            let Some((name, mapping, valid, invalid, flags, pool, charges)) = WINDOWS
                .iter()
                .find(|(name, ..)| ty.name().iter().copied().eq(name.encode_utf16()))
            else {
                return Err("a type has a name Windows has no type for");
            };
            let ours = ty.generic_mapping_copy();
            let ours = [
                ours.GenericRead,
                ours.GenericWrite,
                ours.GenericExecute,
                ours.GenericAll,
            ];
            // SAFETY: a static type's own initializer, a plain number.
            let our_valid = unsafe { (*ty.raw_ptr()).TypeInfo.ValidAccessMask };
            if ours != *mapping || our_valid != *valid {
                kprintln!(
                    "ob.type-rights: {name}: {ours:x?} valid {our_valid:x}, Windows {mapping:x?} valid {valid:x}"
                );
                verdict = Err("a type's generic rights or valid access are not Windows'");
            }
            let info = ty.initializer();
            let ours = (
                info.InvalidAttributes,
                info.ObjectTypeFlags & (SECURITY_REQUIRED | MAINTAIN_HANDLE_COUNT),
                info.PoolType,
                [info.DefaultPagedPoolCharge, info.DefaultNonPagedPoolCharge],
            );
            if ours != (*invalid, *flags, *pool, *charges) {
                kprintln!(
                    "ob.type-rights: {name}: {ours:x?}, Windows {:x?}",
                    (invalid, flags, pool, charges)
                );
                verdict = Err("a type's attributes, flags, pool or charges are not Windows'");
            }
        }
        verdict
    }

    pub(crate) fn type_test() -> Result<(), &'static str> {
        for (variable, name, index) in [
            (&ExEventObjectType, "Event", EVENT_TYPE.index()),
            (&PsThreadType, "Thread", THREAD_TYPE.index()),
            (&IoDeviceObjectType, "Device", DEVICE_TYPE.index()),
            (&PsJobType, "Job", JOB_TYPE.index()),
        ] {
            // SAFETY: the variable holds the address of a static type.
            let ty = unsafe { &*variable.value() };
            if !ty.name().iter().copied().eq(name.encode_utf16()) {
                return Err("a type does not have Windows' name for it");
            }
            // SAFETY: reading POD `Length` field of static `OBJECT_TYPE`.
            let init_len = unsafe { (*ty.raw_ptr()).TypeInfo.Length };
            if usize::from(init_len) != size_of::<OBJECT_TYPE_INITIALIZER>() {
                return Err("a type's initializer does not state its size");
            }
            if ty.index() != index || index < FIRST_TYPE_INDEX {
                return Err("a type has the wrong index");
            }
        }
        // Every type is known by its index, and no two share one.
        for (at, ty) in TYPES.iter().enumerate() {
            if usize::from(ty.index()) != usize::from(FIRST_TYPE_INDEX) + at {
                return Err("a type is not listed under its index");
            }
        }
        // Objects big enough to get pages of their own, so their headers'
        // addresses differ in the byte that takes part.
        let mut bodies = [core::ptr::null_mut::<u8>(); 4];
        let mut verdict = Ok(());
        for (pages, body) in bodies.iter_mut().enumerate() {
            match create(&EVENT_TYPE, (pages + 1) * crate::memory::PAGE_SIZE) {
                Some(new) => *body = new,
                None => verdict = Err("no memory"),
            }
        }
        let cookie = type_cookie();
        let stored = bodies.map(|body| {
            if body.is_null() {
                return None;
            }
            // SAFETY: a live object made above.
            let byte = unsafe { (*header!(body)).TypeIndex.load(Ordering::Relaxed) };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "extracting bits 8..16 of header address for TypeIndex obfuscation check"
            )]
            let addr_byte = ((header!(body) as u64) >> 8) as u8;
            Some((byte, addr_byte))
        });
        for (body, stored) in bodies.iter().zip(stored) {
            let Some((byte, _)) = stored else { continue };
            let expected = type_index(EVENT_TYPE.index(), cookie, header!(*body) as u64);
            // SAFETY: a live object made above.
            if byte != expected || !core::ptr::eq(unsafe { type_of(*body) }, &raw const EVENT_TYPE)
            {
                verdict = verdict.and(Err("a header does not lead back to the object's type"));
            }
        }
        let differ = |pick: fn((u8, u8)) -> u8| {
            let mut seen = stored.iter().flatten().map(|s| pick(*s));
            seen.next().is_some_and(|first| seen.any(|b| b != first))
        };
        if verdict.is_ok() && !differ(|(_, address)| address) {
            verdict = Err("the test's objects all share the address byte");
        }
        if verdict.is_ok() && !differ(|(byte, _)| byte) {
            verdict = Err("the type index is stored as it is, not hidden by the header's address");
        }
        for body in bodies {
            if !body.is_null() {
                // SAFETY: the creating reference of an object made above.
                unsafe { dereference(body) };
            }
        }
        // `ObCreateObject` must refuse NK-private types (`SafeBody` types plus
        // `PROCESS_TYPE` and `THREAD_TYPE`) and forged non-table `ObjectType`
        // pointers.
        static FORGED_NAME: [u16; 4] = [b'F' as u16, b'a' as u16, b'k' as u16, b'e' as u16];
        let forged_ty = ObjectType::new(FIRST_TYPE_INDEX, &FORGED_NAME, None);
        if ObjectType::from_driver_addr((&raw const forged_ty).addr()).is_some() {
            verdict = verdict.and(Err(
                "ObjectType::from_driver accepted a non-table ObjectType pointer",
            ));
        }
        for bad_ty in [
            &raw const TOKEN_TYPE,
            &raw const PROCESS_TYPE,
            &raw const THREAD_TYPE,
            &raw const forged_ty,
        ] {
            let mut rejected: *mut c_void = core::ptr::null_mut();
            // SAFETY: valid pointer and stack output slot.
            let create_priv = unsafe {
                ObCreateObject(
                    nk_ntabi::io::KERNEL_MODE,
                    bad_ty,
                    core::ptr::null(),
                    nk_ntabi::io::KERNEL_MODE,
                    core::ptr::null_mut(),
                    8,
                    0,
                    0,
                    &raw mut rejected,
                )
            };
            if create_priv != STATUS_OBJECT_TYPE_MISMATCH || !rejected.is_null() {
                verdict = verdict.and(Err(
                    "ObCreateObject permitted foreign creation of NK-private or forged type",
                ));
            }
        }
        verdict
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
