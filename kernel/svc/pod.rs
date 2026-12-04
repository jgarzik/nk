//! Plain-old-data (`FromBytes` / `IntoBytes` / `Pod`) marker traits for the
//! user/kernel memory boundary (`SVC-1`, `ARCH-9`).
//!
//! - [`FromBytes`]: every bit pattern of `size_of::<Self>()` bytes is a valid
//!   `Self` value (no `bool`, `char`, `NonNull`, references, or Rust `enum`s).
//!   Required for reading values from untrusted caller memory.
//! - [`IntoBytes`]: every byte of `size_of::<Self>()` is covered by an explicit
//!   initialized field (zero implicit padding bytes). Required for writing
//!   values to user memory so kernel stack bytes can never leak through struct
//!   padding (`ARCH-9`).
//! - [`Pod`]: blanket trait for types that are both [`FromBytes`] and
//!   [`IntoBytes`].

use core::ffi::c_void;

/// Types for which every bit pattern is a valid value (safe to read from
/// untrusted caller memory via fault-protected copy).
///
/// # Safety
/// Every sequence of `size_of::<Self>()` arbitrary bytes must form a valid
/// value of `Self` with no invalid bit patterns (unlike `bool`, `char`,
/// `NonNull<T>`, `&T`, or Rust `enum`s).
pub unsafe trait FromBytes: Copy + 'static {}

/// Types with zero uninitialized implicit padding bytes (safe to copy to
/// untrusted user memory without leaking kernel stack/pool bytes).
///
/// # Safety
/// Every byte in `0..size_of::<Self>()` must belong to an initialized field
/// (no implicit compiler-inserted padding bytes), and no field may require
/// validity invariants violated by reading its raw bytes.
pub unsafe trait IntoBytes: Copy + 'static {}

/// Plain-old-data types that are both [`FromBytes`] and [`IntoBytes`].
pub trait Pod: FromBytes + IntoBytes {}
impl<T: FromBytes + IntoBytes> Pod for T {}

macro_rules! impl_pod_prim {
    ($($T:ty),* $(,)?) => {
        $(
            // SAFETY: primitive integer type; all bit patterns are valid and
            // there are no padding bytes.
            unsafe impl FromBytes for $T {}
            // SAFETY: primitive integer type; no padding bytes.
            unsafe impl IntoBytes for $T {}
        )*
    };
}

impl_pod_prim!(
    u8, i8, u16, i16, u32, i32, u64, i64, u128, i128, usize, isize
);

// SAFETY: raw pointers carry no validity invariant beyond bit width (like
// integers) and have no padding bytes.
unsafe impl<T: 'static> FromBytes for *const T {}
// SAFETY: raw pointers have no padding bytes.
unsafe impl<T: 'static> IntoBytes for *const T {}
// SAFETY: raw pointers carry no validity invariant beyond bit width.
unsafe impl<T: 'static> FromBytes for *mut T {}
// SAFETY: raw pointers have no padding bytes.
unsafe impl<T: 'static> IntoBytes for *mut T {}

// SAFETY: arrays of `FromBytes` elements are `FromBytes`.
unsafe impl<T: FromBytes, const N: usize> FromBytes for [T; N] {}
// SAFETY: contiguous arrays of padding-free `IntoBytes` elements have no padding.
unsafe impl<T: IntoBytes, const N: usize> IntoBytes for [T; N] {}

// SAFETY: `Handle` is `#[repr(transparent)]` over `usize`.
unsafe impl FromBytes for nk_ntabi::ob::Handle {}
// SAFETY: `Handle` is `#[repr(transparent)]` over `usize` (no padding).
unsafe impl IntoBytes for nk_ntabi::ob::Handle {}

/// Declare a `#[repr(C)]` struct as [`FromBytes`] after statically verifying
/// that every listed field exists with the given [`FromBytes`] type.
///
/// Use this for ABI input structs that contain mandatory C alignment padding
/// (such as `UNICODE_STRING` or `OBJECT_ATTRIBUTES`) and are read from callers
/// rather than written back wholesale.
#[macro_export]
macro_rules! impl_from_bytes_struct {
    ($T:path { $($f:ident : $F:ty),* $(,)? }) => {
        const _: () = {
            fn _assert_from_bytes<P: $crate::svc::pod::FromBytes>() {}
            $( let _ = _assert_from_bytes::<$F>; )*
            fn _check_fields(v: &$T) {
                // Exhaustive destructuring guarantees no unlisted field can be
                // added to `$T` without also being checked `FromBytes`.
                let $T { $($f: _),* } = *v;
                $( let _: &$F = &v.$f; )*
            }
            let _ = _check_fields;
        };
        // SAFETY: every field of `$T` is exhaustively listed and verified
        // `FromBytes` above; all bit patterns are valid for `#[repr(C)]` `$T`.
        unsafe impl $crate::svc::pod::FromBytes for $T {}
    };
}

/// Declare a `#[repr(C)]` struct as both [`FromBytes`] and [`IntoBytes`]
/// ([`Pod`]) after statically verifying that every field is [`Pod`] and that
/// the sum of field sizes equals `size_of::<$T>()` (zero implicit padding).
#[macro_export]
macro_rules! impl_pod_struct {
    ($T:path { $($f:ident : $F:ty),* $(,)? }) => {
        const _: () = {
            fn _assert_pod<P: $crate::svc::pod::Pod>() {}
            $( let _ = _assert_pod::<$F>; )*
            fn _check_fields(v: &$T) {
                let $T { $($f: _),* } = *v;
                $( let _: &$F = &v.$f; )*
            }
            let _ = _check_fields;
            assert!(
                core::mem::size_of::<$T>() == 0usize $(+ core::mem::size_of::<$F>())*,
                concat!(stringify!($T), " has implicit padding bytes and cannot implement IntoBytes/Pod")
            );
        };
        // SAFETY: all fields are exhaustively verified `Pod` and sum to
        // `size_of::<$T>()` with zero padding.
        unsafe impl $crate::svc::pod::FromBytes for $T {}
        // SAFETY: verified padding-free above.
        unsafe impl $crate::svc::pod::IntoBytes for $T {}
    };
}

// ---- Core `nk_ntabi` boundary structs -----------------------------------

// Input structs with mandatory Windows C alignment padding (`FromBytes` only;
// written out via explicit padding-zeroing helpers such as `write_iosb` or
// `write_unicode_string`):
impl_from_bytes_struct!(nk_ntabi::io::UNICODE_STRING {
    Length: u16,
    MaximumLength: u16,
    Buffer: *mut u16,
});

impl_from_bytes_struct!(nk_ntabi::io::IO_STATUS_BLOCK {
    Status: i32,
    Information: usize,
});

impl_from_bytes_struct!(nk_ntabi::ob::OBJECT_ATTRIBUTES {
    Length: u32,
    RootDirectory: *mut c_void,
    ObjectName: *const nk_ntabi::io::UNICODE_STRING,
    Attributes: u32,
    SecurityDescriptor: *mut c_void,
    SecurityQualityOfService: *mut c_void,
});

impl_from_bytes_struct!(nk_ntabi::se::SID_AND_ATTRIBUTES {
    Sid: *mut c_void,
    Attributes: u32,
});

impl_pod_struct!(nk_ntabi::se::TOKEN_OWNER {
    Owner: *mut c_void,
});

impl_pod_struct!(nk_ntabi::se::TOKEN_PRIMARY_GROUP {
    PrimaryGroup: *mut c_void,
});

impl_pod_struct!(nk_ntabi::se::TOKEN_DEFAULT_DACL {
    DefaultDacl: *mut c_void,
});

impl_from_bytes_struct!(nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE {
    Length: u32,
    ImpersonationLevel: u32,
    ContextTrackingMode: u8,
    EffectiveOnly: u8,
});

impl_from_bytes_struct!(
    nk_ntabi::sysinfo::SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT {
        Gsiv: u32,
        ControllerInterrupt: u8,
        EdgeInterrupt: u8,
        IsPrimaryInterrupt: u8,
        TargetAffinity: nk_ntabi::interrupt::GROUP_AFFINITY,
    }
);

impl_from_bytes_struct!(nk_ntabi::user::CURDIR {
    DosPath: nk_ntabi::io::UNICODE_STRING,
    Handle: *mut c_void,
});

impl_from_bytes_struct!(nk_ntabi::user::RTL_DRIVE_LETTER_CURDIR {
    Flags: u16,
    Length: u16,
    TimeStamp: u32,
    DosPath: nk_ntabi::io::UNICODE_STRING,
});

impl_from_bytes_struct!(nk_ntabi::user::RTL_USER_PROCESS_PARAMETERS {
    MaximumLength: u32,
    Length: u32,
    Flags: u32,
    DebugFlags: u32,
    ConsoleHandle: *mut c_void,
    ConsoleFlags: u32,
    _pad0: u32,
    StandardInput: *mut c_void,
    StandardOutput: *mut c_void,
    StandardError: *mut c_void,
    CurrentDirectory: nk_ntabi::user::CURDIR,
    DllPath: nk_ntabi::io::UNICODE_STRING,
    ImagePathName: nk_ntabi::io::UNICODE_STRING,
    CommandLine: nk_ntabi::io::UNICODE_STRING,
    Environment: *mut c_void,
    StartingX: u32,
    StartingY: u32,
    CountX: u32,
    CountY: u32,
    CountCharsX: u32,
    CountCharsY: u32,
    FillAttribute: u32,
    WindowFlags: u32,
    ShowWindowFlags: u32,
    _pad1: u32,
    WindowTitle: nk_ntabi::io::UNICODE_STRING,
    DesktopInfo: nk_ntabi::io::UNICODE_STRING,
    ShellInfo: nk_ntabi::io::UNICODE_STRING,
    RuntimeData: nk_ntabi::io::UNICODE_STRING,
    CurrentDirectores: [nk_ntabi::user::RTL_DRIVE_LETTER_CURDIR; 32],
    EnvironmentSize: usize,
    EnvironmentVersion: usize,
    PackageDependencyData: *mut c_void,
    ProcessGroupId: u32,
    LoaderThreads: u32,
    RedirectionDllName: nk_ntabi::io::UNICODE_STRING,
    HeapPartitionName: nk_ntabi::io::UNICODE_STRING,
    DefaultThreadpoolCpuSetMasks: *mut u64,
    DefaultThreadpoolCpuSetMaskCount: u32,
    DefaultThreadpoolThreadMaximum: u32,
});

impl_from_bytes_struct!(nk_ntabi::seh::x64::XSAVE_FORMAT {
    ControlWord: u16,
    StatusWord: u16,
    TagWord: u8,
    Reserved1: u8,
    ErrorOpcode: u16,
    ErrorOffset: u32,
    ErrorSelector: u16,
    Reserved2: u16,
    DataOffset: u32,
    DataSelector: u16,
    Reserved3: u16,
    MxCsr: u32,
    MxCsr_Mask: u32,
    FloatRegisters: [nk_ntabi::seh::M128A; 8],
    XmmRegisters: [nk_ntabi::seh::M128A; 16],
    Reserved4: [u8; 96],
});

impl_from_bytes_struct!(nk_ntabi::seh::x64::CONTEXT {
    PHome: [u64; 6],
    ContextFlags: u32,
    MxCsr: u32,
    SegCs: u16,
    SegDs: u16,
    SegEs: u16,
    SegFs: u16,
    SegGs: u16,
    SegSs: u16,
    EFlags: u32,
    Dr0: u64,
    Dr1: u64,
    Dr2: u64,
    Dr3: u64,
    Dr6: u64,
    Dr7: u64,
    Rax: u64,
    Rcx: u64,
    Rdx: u64,
    Rbx: u64,
    Rsp: u64,
    Rbp: u64,
    Rsi: u64,
    Rdi: u64,
    R8: u64,
    R9: u64,
    R10: u64,
    R11: u64,
    R12: u64,
    R13: u64,
    R14: u64,
    R15: u64,
    Rip: u64,
    FltSave: nk_ntabi::seh::x64::XSAVE_FORMAT,
    VectorRegister: [nk_ntabi::seh::M128A; 26],
    VectorControl: u64,
    DebugControl: u64,
    LastBranchToRip: u64,
    LastBranchFromRip: u64,
    LastExceptionToRip: u64,
    LastExceptionFromRip: u64,
});

impl_pod_struct!(nk_ntabi::seh::arm64::NEON128 {
    Low: u64,
    High: i64,
});

impl_from_bytes_struct!(nk_ntabi::seh::arm64::CONTEXT {
    ContextFlags: u32,
    Cpsr: u32,
    X: [u64; 29],
    Fp: u64,
    Lr: u64,
    Sp: u64,
    Pc: u64,
    V: [nk_ntabi::seh::arm64::NEON128; 32],
    Fpcr: u32,
    Fpsr: u32,
    Bcr: [u32; 8],
    Bvr: [u64; 8],
    Wcr: [u32; 2],
    Wvr: [u64; 2],
});

// Padding-free `Pod` structs (both `FromBytes` and `IntoBytes`):
impl_pod_struct!(nk_ntabi::interrupt::GROUP_AFFINITY {
    Mask: usize,
    Group: u16,
    Reserved: [u16; 3],
});

impl_pod_struct!(nk_ntabi::ob::GENERIC_MAPPING {
    GenericRead: u32,
    GenericWrite: u32,
    GenericExecute: u32,
    GenericAll: u32,
});

impl_pod_struct!(nk_ntabi::ex::GUID {
    Data1: u32,
    Data2: u16,
    Data3: u16,
    Data4: [u8; 8],
});

impl_pod_struct!(nk_ntabi::se::LUID {
    LowPart: u32,
    HighPart: i32,
});

impl_pod_struct!(nk_ntabi::se::LUID_AND_ATTRIBUTES {
    Luid: nk_ntabi::se::LUID,
    Attributes: u32,
});

impl_pod_struct!(nk_ntabi::se::PRIVILEGE_SET {
    PrivilegeCount: u32,
    Control: u32,
    Privilege: [nk_ntabi::se::LUID_AND_ATTRIBUTES; 1],
});

impl_pod_struct!(nk_ntabi::seh::EXCEPTION_RECORD {
    ExceptionCode: u32,
    ExceptionFlags: u32,
    ExceptionRecord: *mut nk_ntabi::seh::EXCEPTION_RECORD,
    ExceptionAddress: *mut c_void,
    NumberParameters: u32,
    __unusedAlignment: u32,
    ExceptionInformation: [u64; nk_ntabi::seh::EXCEPTION_MAXIMUM_PARAMETERS],
});

impl_pod_struct!(nk_ntabi::seh::M128A {
    Low: u64,
    High: i64,
});

impl_pod_struct!(nk_ntabi::user::CLIENT_ID {
    UniqueProcess: *mut c_void,
    UniqueThread: *mut c_void,
});

impl_pod_struct!(nk_ntabi::user::KCONTINUE_ARGUMENT {
    ContinueType: u32,
    ContinueFlags: u32,
    Reserved: [u64; 2],
});

impl_pod_struct!(nk_ntabi::cm::KEY_VALUE_ENTRY {
    ValueName: *mut nk_ntabi::io::UNICODE_STRING,
    DataLength: u32,
    DataOffset: u32,
    Type: u32,
    _pad: u32,
});

impl_pod_struct!(nk_ntabi::io::FILE_COMPLETION_INFORMATION {
    Port: *mut c_void,
    Key: *mut c_void,
});

impl_pod_struct!(nk_ntabi::io::FILE_IO_COMPLETION_NOTIFICATION_INFORMATION { Flags: u32 });

impl_pod_struct!(nk_ntabi::mm::SECTION_BASIC_INFORMATION {
    BaseAddress: u64,
    AllocationAttributes: u32,
    _pad0: u32,
    MaximumSize: i64,
});

impl_pod_struct!(nk_ntabi::mm::SECTION_IMAGE_INFORMATION {
    TransferAddress: u64,
    ZeroBits: u32,
    _pad0: u32,
    MaximumStackSize: u64,
    CommittedStackSize: u64,
    SubSystemType: u32,
    SubSystemMinorVersion: u16,
    SubSystemMajorVersion: u16,
    MajorOperatingSystemVersion: u16,
    MinorOperatingSystemVersion: u16,
    ImageCharacteristics: u16,
    DllCharacteristics: u16,
    Machine: u16,
    ImageContainsCode: u8,
    ImageFlags: u8,
    LoaderFlags: u32,
    ImageFileSize: u32,
    CheckSum: u32,
});

impl_pod_struct!(nk_ntabi::mm::MEMORY_BASIC_INFORMATION {
    BaseAddress: u64,
    AllocationBase: u64,
    AllocationProtect: u32,
    PartitionId: u16,
    _pad0: u16,
    RegionSize: u64,
    State: u32,
    Protect: u32,
    Type: u32,
    _pad1: u32,
});

impl_pod_struct!(nk_ntabi::mm::MEMORY_REGION_INFORMATION {
    AllocationBase: u64,
    AllocationProtect: u32,
    RegionType: u32,
    RegionSize: u64,
    CommitSize: u64,
    PartitionId: u64,
    NodePreference: u64,
});

impl_pod_struct!(nk_ntabi::mm::MEMORY_IMAGE_INFORMATION {
    ImageBase: u64,
    SizeOfImage: u64,
    ImageFlags: u32,
    _pad0: u32,
});

impl_pod_struct!(nk_ntabi::mm::MEM_ADDRESS_REQUIREMENTS {
    LowestStartingAddress: u64,
    HighestEndingAddress: u64,
    Alignment: u64,
});

impl_pod_struct!(nk_ntabi::mm::MEMORY_RANGE_ENTRY {
    VirtualAddress: u64,
    NumberOfBytes: u64,
});

impl_pod_struct!(nk_ntabi::etw::GUID {
    Data1: u32,
    Data2: u16,
    Data3: u16,
    Data4: [u8; 8],
});

impl_pod_struct!(nk_ntabi::mm::MEM_EXTENDED_PARAMETER {
    Type: u64,
    Value: u64,
});

impl_pod_struct!(nk_ntabi::sysinfo::NUMA_NODE_RELATIONSHIP_ENTRY {
    Relationship: u32,
    Size: u32,
    NodeNumber: u32,
    Reserved: [u8; 20],
    GroupMask: nk_ntabi::interrupt::GROUP_AFFINITY,
});

impl_pod_struct!(nk_ntabi::sysinfo::GROUP_RELATIONSHIP_ENTRY {
    Relationship: u32,
    Size: u32,
    MaximumGroupCount: u16,
    ActiveGroupCount: u16,
    Reserved: [u8; 20],
    MaximumProcessorCount: u8,
    ActiveProcessorCount: u8,
    Reserved2: [u8; 38],
    ActiveProcessorMask: usize,
});

impl_pod_struct!(nk_ntabi::sysinfo::SYSTEM_THREAD_CID_PRIORITY_INFORMATION {
    ClientId: nk_ntabi::user::CLIENT_ID,
    Priority: i32,
    _pad: u32,
});

impl_pod_struct!(nk_ntabi::alpc::PORT_MESSAGE {
    DataLength: u16,
    TotalLength: u16,
    Type: u16,
    DataInfoOffset: u16,
    ClientId: nk_ntabi::user::CLIENT_ID,
    MessageId: u32,
    _pad: u32,
    ClientViewSizeOrCallbackId: usize,
});

impl_from_bytes_struct!(nk_ntabi::alpc::ALPC_PORT_ATTRIBUTES {
    Flags: u32,
    SecurityQos: nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE,
    MaxMessageLength: usize,
    MemoryBandwidth: usize,
    MaxPoolUsage: usize,
    MaxSectionSize: usize,
    MaxViewSize: usize,
    MaxTotalSectionSize: usize,
    DupObjectTypes: u32,
    Reserved: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES {
    AllocatedAttributes: u32,
    ValidAttributes: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_DATA_VIEW_ATTR {
    Flags: u32,
    _pad: u32,
    SectionHandle: *mut c_void,
    ViewBase: *mut c_void,
    ViewSize: usize,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_SECURITY_ATTR {
    Flags: u32,
    _pad: u32,
    QoS: *mut nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE,
    ContextHandle: usize,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_CONTEXT_ATTR {
    PortContext: *mut c_void,
    MessageContext: *mut c_void,
    Sequence: u32,
    MessageId: u32,
    CallbackId: u32,
    _pad: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_HANDLE_ATTR {
    Flags: u32,
    _pad: u32,
    Handle: *mut c_void,
    ObjectType: u32,
    DesiredAccess: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_HANDLE_ATTR32 {
    Flags: u32,
    Handle: u32,
    ObjectType: u32,
    DesiredAccess: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_MESSAGE_HANDLE_INFO {
    Index: u32,
    Flags: u32,
    Handle: u32,
    ObjectType: u32,
    GrantedAccess: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_PORT_ASSOCIATE_COMPLETION_PORT {
    CompletionKey: *mut c_void,
    CompletionPort: *mut c_void,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_REGISTER_CALLBACK {
    CallbackObject: *mut c_void,
    CallbackContext: *mut c_void,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_BASIC_INFORMATION {
    Flags: u32,
    SequenceNo: u32,
    PortContext: *mut c_void,
});

impl_pod_struct!(nk_ntabi::alpc::PORT_VIEW {
    Length: u32,
    _pad: u32,
    SectionHandle: *mut c_void,
    SectionOffset: u32,
    _pad2: u32,
    ViewSize: usize,
    ViewBase: *mut c_void,
    ViewRemoteBase: *mut c_void,
});

impl_pod_struct!(nk_ntabi::alpc::REMOTE_PORT_VIEW {
    Length: u32,
    _pad: u32,
    ViewSize: usize,
    ViewBase: *mut c_void,
});

impl_pod_struct!(nk_ntabi::io::UNICODE_STRING64 {
    Length: u16,
    MaximumLength: u16,
    _pad0: u32,
    Buffer: u64,
});

impl_pod_struct!(nk_ntabi::user::PROCESS_BASIC_INFORMATION {
    ExitStatus: nk_ntabi::status::NTSTATUS,
    _pad0: u32,
    PebBaseAddress: *mut nk_ntabi::user::PEB,
    AffinityMask: usize,
    BasePriority: i32,
    _pad1: u32,
    UniqueProcessId: usize,
    InheritedFromUniqueProcessId: usize,
});

impl_pod_struct!(nk_ntabi::user::THREAD_BASIC_INFORMATION {
    ExitStatus: nk_ntabi::status::NTSTATUS,
    _pad0: u32,
    TebBaseAddress: *mut nk_ntabi::user::TEB,
    ClientId: nk_ntabi::user::CLIENT_ID,
    AffinityMask: usize,
    Priority: i32,
    BasePriority: i32,
});
