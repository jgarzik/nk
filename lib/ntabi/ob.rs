//! Object-manager facts a binary can see: the header in front of every
//! object the object manager allocates, and what a kernel handle looks
//! like.

use crate::DriverFn;
use crate::io::UNICODE_STRING;
use crate::status::NTSTATUS;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI64, AtomicPtr, AtomicU8, AtomicU32, AtomicUsize};

/// `OBJECT_HEADER`, up to where the object itself (`Body`) begins. The
/// x86-64 layout is checked against Windows 10 19041/19045 public PDB symbols
/// (`lib/ntabi/pdb.rs`).
#[repr(C)]
pub struct OBJECT_HEADER {
    /// Atomic kernel reference count (`ObfReferenceObject` / `ObfDereferenceObject`).
    pub PointerCount: AtomicI64,
    /// Atomic open handle count.
    pub HandleCount: AtomicI64,
    /// Atomic per-object spin lock guarding `SecurityDescriptor` (`Rank::ObjectHeader`).
    pub Lock: AtomicUsize,
    /// Atomic object type index (validated locklessly by `ob::object`).
    pub TypeIndex: AtomicU8,
    pub TraceFlags: u8,
    /// Atomic optional-header bitmask (validated locklessly by `ob::object`).
    pub InfoMask: AtomicU8,
    /// Atomic object flags (`OB_FLAG_PERMANENT_OBJECT`, `OB_FLAG_EXCLUSIVE_OBJECT`).
    pub Flags: AtomicU8,
    /// Atomic header liveness/state tag (`ob::object`).
    pub Reserved: AtomicU32,
    pub ObjectCreateInfo: *mut c_void,
    /// Plain under `Lock`.
    pub SecurityDescriptor: *mut c_void,
}

/// `OBJECT_HEADER.Flags`: the object is exclusive (`OBJ_EXCLUSIVE`): only
/// handles opened by its creating process (or kernel mode) are permitted.
pub const OB_FLAG_EXCLUSIVE_OBJECT: u8 = 0x08;

/// `OBJECT_HEADER.Flags`: the object is permanent (`OBJ_PERMANENT`): it
/// keeps its name when its last handle closes. `ObMakeTemporaryObject`
/// clears the bit.
pub const OB_FLAG_PERMANENT_OBJECT: u8 = 0x10;

/// `OBJECT_HEADER.InfoMask`: an `OBJECT_HEADER_NAME_INFO` precedes the
/// header. Each bit of the mask stands for one optional header in front
/// of the fixed one; NK makes only this one, which then sits directly
/// before the header.
pub const OB_INFOMASK_NAME: u8 = 0x02;

/// `OBJECT_HEADER_NAME_INFO`: where a named object is in the namespace.
/// Private to Windows; read by `ObQueryNameString` and by Microsoft's
/// own binaries. The x86-64 layout is checked against the kernel's
/// symbols.
#[repr(C)]
pub struct OBJECT_HEADER_NAME_INFO {
    /// The directory object holding the name; null once the object has
    /// lost its name (atomic publication pointer).
    pub Directory: AtomicPtr<c_void>,
    /// The name within that directory: the path's last component.
    pub Name: crate::io::UNICODE_STRING,
    pub ReferenceCount: i32,
    /// Atomic name-info state word (`ob::object`).
    pub Reserved: AtomicU32,
}

/// Size of `OBJECT_DIRECTORY`, a directory object's body.
pub const OBJECT_DIRECTORY_SIZE: usize = 0x158;

/// `OBJECT_SYMBOLIC_LINK`: a symbolic-link object's body.
#[repr(C)]
pub struct OBJECT_SYMBOLIC_LINK {
    pub CreationTime: i64,
    /// Where the link leads. (A union with a callback and its context,
    /// for links the kernel resolves in code.)
    pub LinkTarget: crate::io::UNICODE_STRING,
    pub DosDeviceDriveIndex: u32,
    pub Flags: u32,
    pub AccessMask: u32,
}

/// An NT object handle (`HANDLE`, `PVOID` in Windows headers): an opaque
/// table index or pseudo-handle sentinel (`-1` current process, `-2` current
/// thread, `-4`/`-5`/`-6` token pseudo-handles), never a dereferenceable
/// pointer.
///
/// Represented as a `#[repr(transparent)]` `usize` so it is ABI-identical to
/// `*mut c_void` on both x86-64 and aarch64, carries no pointer provenance,
/// and is `Send + Sync` without `unsafe`.
#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, Debug)]
pub struct Handle(pub usize);

impl Handle {
    /// The null handle (`NULL` / `0`).
    pub const NULL: Self = Self(0);
    /// `NtCurrentProcess()` (`(HANDLE)-1`).
    pub const CURRENT_PROCESS: Self = Self(usize::MAX);
    /// `NtCurrentThread()` (`(HANDLE)-2`).
    pub const CURRENT_THREAD: Self = Self(usize::MAX - 1);
    /// `NtCurrentProcessToken()` (`(HANDLE)-4`).
    pub const CURRENT_PROCESS_TOKEN: Self = Self(usize::MAX - 3);
    /// `NtCurrentThreadToken()` (`(HANDLE)-5`).
    pub const CURRENT_THREAD_TOKEN: Self = Self(usize::MAX - 4);
    /// `NtCurrentEffectiveToken()` (`(HANDLE)-6`).
    pub const CURRENT_EFFECTIVE_TOKEN: Self = Self(usize::MAX - 5);

    /// Construct from a raw `HANDLE` pointer value (stripping provenance).
    #[inline(always)]
    pub fn from_raw(raw: *mut c_void) -> Self {
        Self(raw.addr())
    }

    /// Construct from an unsigned 64-bit handle encoding.
    #[inline(always)]
    pub const fn from_u64(raw: u64) -> Self {
        Self(raw as usize)
    }

    /// Construct from a raw syscall argument slot.
    #[inline(always)]
    pub const fn from_usize(raw: usize) -> Self {
        Self(raw)
    }

    /// Convert to a raw `HANDLE` pointer value (without provenance).
    #[inline(always)]
    pub const fn as_raw(self) -> *mut c_void {
        core::ptr::without_provenance_mut(self.0)
    }

    /// Raw handle value as `u64`.
    #[inline(always)]
    pub const fn as_u64(self) -> u64 {
        self.0 as u64
    }

    /// Raw handle value as `usize`.
    #[inline(always)]
    pub const fn as_usize(self) -> usize {
        self.0
    }

    /// Raw handle value as signed `isize` (for pseudo-handle matching).
    #[inline(always)]
    pub const fn as_isize(self) -> isize {
        self.0 as isize
    }

    /// Whether this is the null handle (`0`).
    #[inline(always)]
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Handle>() == size_of::<*mut c_void>());
    assert!(align_of::<Handle>() == align_of::<*mut c_void>());
    assert!(size_of::<OBJECT_HEADER_NAME_INFO>() == 0x20);
    assert!(offset_of!(OBJECT_HEADER_NAME_INFO, Name) == 0x08);
    assert!(offset_of!(OBJECT_HEADER_NAME_INFO, ReferenceCount) == 0x18);
    assert!(size_of::<OBJECT_SYMBOLIC_LINK>() == 0x28);
    assert!(offset_of!(OBJECT_SYMBOLIC_LINK, LinkTarget) == 0x08);
    assert!(offset_of!(OBJECT_SYMBOLIC_LINK, DosDeviceDriveIndex) == 0x18);
    assert!(offset_of!(OBJECT_SYMBOLIC_LINK, AccessMask) == 0x20);
    // A name-info header in front keeps the header 16-byte aligned.
    assert!(size_of::<OBJECT_HEADER_NAME_INFO>() % 16 == 0);
};

/// `OBJECT_ATTRIBUTES.Attributes` flags (`ntdef.h` / `wdm.h`).
pub const OBJ_PROTECT_CLOSE: u32 = 0x0000_0001;
pub const OBJ_INHERIT: u32 = 0x0000_0002;
pub const OBJ_PERMANENT: u32 = 0x0000_0010;
pub const OBJ_EXCLUSIVE: u32 = 0x0000_0020;
pub const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
pub const OBJ_OPENIF: u32 = 0x0000_0080;
pub const OBJ_OPENLINK: u32 = 0x0000_0100;
pub const OBJ_KERNEL_HANDLE: u32 = 0x0000_0200;
pub const OBJ_FORCE_ACCESS_CHECK: u32 = 0x0000_0400;
pub const OBJ_IGNORE_IMPERSONATED_DEVICEMAP: u32 = 0x0000_0800;
/// The attributes a caller may set: `OBJ_VALID_ATTRIBUTES` of `wdm.h`,
/// 0x1FF2, and 0x10000, which has no public name. Of the 32 bits, one at a
/// time, Windows 10 19045.2006 refuses every other for every type of
/// object asked for (`ob.attr` in `oracle/user/nkt.txt`), and refuses some
/// of these for one type or another (`InvalidAttributes`).
pub const OBJ_VALID_ATTRIBUTES: u32 = 0x0001_1FF2;

/// [`OBJECT_ATTRIBUTES`](https://learn.microsoft.com/en-us/windows/win32/api/ntdef/ns-ntdef-_object_attributes):
/// how a caller names the object it wants opened or created.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OBJECT_ATTRIBUTES {
    pub Length: u32,
    pub RootDirectory: *mut c_void,
    pub ObjectName: *const crate::io::UNICODE_STRING,
    pub Attributes: u32,
    pub SecurityDescriptor: *mut c_void,
    pub SecurityQualityOfService: *mut c_void,
}

const _: () = {
    assert!(core::mem::size_of::<OBJECT_ATTRIBUTES>() == 48);
    assert!(core::mem::offset_of!(OBJECT_ATTRIBUTES, RootDirectory) == 8);
    assert!(core::mem::offset_of!(OBJECT_ATTRIBUTES, ObjectName) == 16);
    assert!(core::mem::offset_of!(OBJECT_ATTRIBUTES, Attributes) == 24);
};

/// `GENERIC_MAPPING`: the specific rights each generic right stands for.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GENERIC_MAPPING {
    pub GenericRead: u32,
    pub GenericWrite: u32,
    pub GenericExecute: u32,
    pub GenericAll: u32,
}

/// `OB_DUMP_METHOD` (`ntifs.h`).
pub type OB_DUMP_METHOD = unsafe extern "C" fn(object: *mut c_void, control: *mut c_void);

/// `OB_OPEN_METHOD` (`ntifs.h`).
pub type OB_OPEN_METHOD = unsafe extern "C" fn(
    open_reason: u32,
    access_mode: i8,
    process: *mut c_void,
    object: *mut c_void,
    granted_access: *mut u32,
    handle_count: u32,
) -> NTSTATUS;

/// What an object's type does with a body nothing refers to any more.
pub type OB_DELETE_METHOD = unsafe extern "C" fn(object: *mut c_void);

/// What an object's type does when a handle to an object is closed:
/// the process whose handle it was, the object, and how many handles
/// that process and the whole system had to it before this one went.
pub type OB_CLOSE_METHOD = unsafe extern "C" fn(
    process: *mut c_void,
    object: *mut c_void,
    process_handle_count: usize,
    system_handle_count: usize,
);

/// `OB_PARSE_METHOD` (`ntifs.h`).
pub type OB_PARSE_METHOD = unsafe extern "C" fn(
    parse_object: *mut c_void,
    object_type: *mut c_void,
    access_state: *mut c_void,
    access_mode: i8,
    attributes: u32,
    complete_name: *mut UNICODE_STRING,
    remaining_name: *mut UNICODE_STRING,
    context: *mut c_void,
    security_qos: *mut c_void,
    object: *mut *mut c_void,
) -> NTSTATUS;

/// `OB_SECURITY_METHOD` (`ntifs.h`).
pub type OB_SECURITY_METHOD = unsafe extern "C" fn(
    object: *mut c_void,
    operation: u32,
    security_information: *mut u32,
    security_descriptor: *mut c_void,
    captured_length: *mut u32,
    objects_security_descriptor: *mut *mut c_void,
    pool_type: u32,
    generic_mapping: *const GENERIC_MAPPING,
    access_mode: i8,
) -> NTSTATUS;

/// `OB_QUERYNAME_METHOD` (`ntifs.h`).
pub type OB_QUERYNAME_METHOD = unsafe extern "C" fn(
    object: *mut c_void,
    has_object_name: u8,
    object_name_info: *mut c_void,
    length: u32,
    return_length: *mut u32,
    access_mode: i8,
) -> NTSTATUS;

/// `OB_OKAYTOCLOSE_METHOD` (`ntifs.h`).
pub type OB_OKAYTOCLOSE_METHOD = unsafe extern "C" fn(
    process: *mut c_void,
    object: *mut c_void,
    handle: *mut c_void,
    previous_mode: i8,
) -> u8;

/// `OBJECT_TYPE_INITIALIZER`: what a type is made from, kept inside it.
/// Private to Windows, but handed to `ObCreateObjectType` and read back
/// by Microsoft's own drivers, so it has Windows' layout (x86-64: checked
/// against the kernel's symbols; arm64: the same, by NK's choice).
#[repr(C)]
pub struct OBJECT_TYPE_INITIALIZER {
    pub Length: u16,
    pub ObjectTypeFlags: u16,
    pub ObjectTypeCode: u32,
    pub InvalidAttributes: u32,
    pub GenericMapping: GENERIC_MAPPING,
    pub ValidAccessMask: u32,
    pub RetainAccess: u32,
    pub PoolType: i32,
    pub DefaultPagedPoolCharge: u32,
    pub DefaultNonPagedPoolCharge: u32,
    pub DumpProcedure: DriverFn<OB_DUMP_METHOD>,
    pub OpenProcedure: DriverFn<OB_OPEN_METHOD>,
    pub CloseProcedure: DriverFn<OB_CLOSE_METHOD>,
    pub DeleteProcedure: DriverFn<OB_DELETE_METHOD>,
    pub ParseProcedure: DriverFn<OB_PARSE_METHOD>,
    pub SecurityProcedure: DriverFn<OB_SECURITY_METHOD>,
    pub QueryNameProcedure: DriverFn<OB_QUERYNAME_METHOD>,
    pub OkayToCloseProcedure: DriverFn<OB_OKAYTOCLOSE_METHOD>,
    pub WaitObjectFlagMask: u32,
    pub WaitObjectFlagOffset: u16,
    pub WaitObjectPointerOffset: u16,
}

/// `OBJECT_TYPE_INITIALIZER.ObjectTypeFlags` (the kernel's public symbols
/// name each bit): namespace lookups for objects of this type are
/// case-insensitive even when the caller omits `OBJ_CASE_INSENSITIVE`.
pub const OB_TYPE_CASE_INSENSITIVE: u16 = 0x0001;
/// `ObjectTypeFlags`: an object of the type always has a security
/// descriptor, named or not.
pub const OB_TYPE_SECURITY_REQUIRED: u16 = 0x0008;
/// `ObjectTypeFlags`: the type counts the handles each process has to
/// one of its objects.
pub const OB_TYPE_MAINTAIN_HANDLE_COUNT: u16 = 0x0010;

/// `OBJECT_TYPE`: a kind of object. A driver holds its address (the
/// value of `*ExEventObjectType`).
#[repr(C)]
pub struct OBJECT_TYPE {
    pub TypeList: crate::ke::LIST_ENTRY,
    pub Name: crate::io::UNICODE_STRING,
    pub DefaultObject: *mut c_void,
    pub Index: u8,
    pub TotalNumberOfObjects: u32,
    pub TotalNumberOfHandles: u32,
    pub HighWaterNumberOfObjects: u32,
    pub HighWaterNumberOfHandles: u32,
    pub TypeInfo: OBJECT_TYPE_INITIALIZER,
    pub TypeLock: usize,
    pub Key: u32,
    pub CallbackList: crate::ke::LIST_ENTRY,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<OBJECT_TYPE_INITIALIZER>() == 0x78);
    assert!(offset_of!(OBJECT_TYPE_INITIALIZER, GenericMapping) == 0xC);
    assert!(offset_of!(OBJECT_TYPE_INITIALIZER, ValidAccessMask) == 0x1C);
    assert!(offset_of!(OBJECT_TYPE_INITIALIZER, PoolType) == 0x24);
    assert!(offset_of!(OBJECT_TYPE_INITIALIZER, OpenProcedure) == 0x38);
    assert!(offset_of!(OBJECT_TYPE_INITIALIZER, DeleteProcedure) == 0x48);
    assert!(offset_of!(OBJECT_TYPE_INITIALIZER, ParseProcedure) == 0x50);
    assert!(offset_of!(OBJECT_TYPE_INITIALIZER, OkayToCloseProcedure) == 0x68);
    assert!(size_of::<OBJECT_TYPE>() == 0xD8);
    assert!(offset_of!(OBJECT_TYPE, Name) == 0x10);
    assert!(offset_of!(OBJECT_TYPE, Index) == 0x28);
    assert!(offset_of!(OBJECT_TYPE, TypeInfo) == 0x40);
    assert!(offset_of!(OBJECT_TYPE, CallbackList) == 0xC8);
};

/// Where the object begins, from the start of its header.
pub const OBJECT_BODY: usize = 0x30;

const _: () = assert!(core::mem::size_of::<OBJECT_HEADER>() == OBJECT_BODY);

/// The bits every kernel handle has set. A driver may test them
/// (`ObIsKernelHandle`), so they are as on Windows.
pub const KERNEL_HANDLE: u64 = 0xFFFF_FFFF_8000_0000;

/// The handle for entry `index` of the kernel handle table. Handles are
/// multiples of four, and none is zero.
pub const fn kernel_handle(index: usize) -> u64 {
    KERNEL_HANDLE | (index as u64 + 1) << 2
}

/// The table entry `handle` names, if it is a kernel handle. The low two
/// bits of a handle are ignored, as on Windows.
pub const fn kernel_handle_index(handle: u64) -> Option<usize> {
    if handle & KERNEL_HANDLE != KERNEL_HANDLE {
        return None;
    }
    match (handle & !KERNEL_HANDLE) >> 2 {
        0 => None,
        n => Some(n as usize - 1),
    }
}

/// The handle by which the System process itself names entry `index`
/// of its table: the kernel handle without the kernel bits. The
/// kernel's handle table is that process's own, as on Windows, so both
/// handles name one entry.
pub const fn process_handle(index: usize) -> u64 {
    (index as u64 + 1) << 2
}

/// The table entry `handle` names for a caller in the System process.
/// A kernel handle is one only for kernel mode: for user mode it is a
/// number like any other, too large to be an entry. Anything else is a
/// handle of the process's own. The low two bits are ignored.
pub const fn handle_index(handle: u64, kernel_mode: bool) -> Option<usize> {
    if handle & KERNEL_HANDLE == KERNEL_HANDLE {
        return if kernel_mode {
            kernel_handle_index(handle)
        } else {
            None
        };
    }
    match handle >> 2 {
        0 => None,
        n => Some((n - 1) as usize),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_handle_names_the_entry_its_kernel_handle_names() {
        for index in [0, 1, 2, 1000] {
            let (kernel, own) = (kernel_handle(index), process_handle(index));
            assert_eq!(own, kernel & !KERNEL_HANDLE);
            assert!((own as i64) > 0 && own % 4 == 0);
            assert_eq!(handle_index(kernel, true), Some(index));
            assert_eq!(handle_index(own, true), Some(index));
            assert_eq!(handle_index(own | 3, false), Some(index));
            assert_eq!(
                handle_index(kernel, false),
                None,
                "no handle at all for user mode"
            );
        }
        assert_eq!(handle_index(0, true), None);
        assert_eq!(handle_index(3, false), None);
        // Not sign-extended: a process handle far past any table.
        assert_eq!(handle_index(0x0000_0000_8000_0004, true), Some(0x2000_0000));
    }

    #[test]
    fn kernel_handles_round_trip() {
        assert_eq!(kernel_handle(0), 0xFFFF_FFFF_8000_0004);
        assert_eq!(kernel_handle(1), 0xFFFF_FFFF_8000_0008);
        for index in [0, 1, 2, 1000, 0x1F_FFFF] {
            assert_eq!(kernel_handle_index(kernel_handle(index)), Some(index));
            // The low bits carry nothing.
            assert_eq!(kernel_handle_index(kernel_handle(index) | 3), Some(index));
        }
    }

    #[test]
    fn what_is_not_a_kernel_handle() {
        assert_eq!(kernel_handle_index(0), None);
        assert_eq!(kernel_handle_index(4), None, "a user handle");
        assert_eq!(
            kernel_handle_index(KERNEL_HANDLE),
            None,
            "entry zero does not exist"
        );
        assert_eq!(kernel_handle_index(KERNEL_HANDLE | 3), None);
        assert_eq!(
            kernel_handle_index(0x0000_0000_8000_0004),
            None,
            "not sign-extended"
        );
        assert_eq!(kernel_handle_index(u64::MAX), Some(0x1FFF_FFFE));
    }

    #[test]
    fn handle_newtype_round_trips_and_sentinels() {
        assert!(Handle::NULL.is_null());
        assert_eq!(Handle::NULL.as_u64(), 0);
        assert!(Handle::NULL.as_raw().is_null());
        assert_eq!(Handle::CURRENT_PROCESS.as_isize(), -1);
        assert_eq!(Handle::CURRENT_THREAD.as_isize(), -2);
        assert_eq!(Handle::CURRENT_PROCESS_TOKEN.as_isize(), -4);
        assert_eq!(Handle::CURRENT_THREAD_TOKEN.as_isize(), -5);
        assert_eq!(Handle::CURRENT_EFFECTIVE_TOKEN.as_isize(), -6);
        let h = Handle::from_u64(kernel_handle(7));
        assert!(!h.is_null());
        assert_eq!(Handle::from_raw(h.as_raw()), h);
        assert_eq!(h.as_u64(), kernel_handle(7));
        let u = Handle::from_usize(0x44);
        assert_eq!(u.as_usize(), 0x44);
        assert_eq!(u.as_u64(), 0x44);
    }
}
