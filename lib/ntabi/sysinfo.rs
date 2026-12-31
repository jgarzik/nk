//! What `ZwQuerySystemInformation` and `RtlQueryModuleInformation` fill
//! in. The kernel-mode headers of the WDK declare none of these; the
//! layouts are the public ones of `winternl.h` and of the auxiliary
//! kernel library (`aux_klib.h`), those of the public symbols, and what
//! `NtQuerySystemInformation` on Windows 10 19045.2006 hands a program.

use core::ffi::c_void;

/// `SYSTEM_INFORMATION_CLASS`: the classes NK answers.
pub const SYSTEM_BASIC_INFORMATION_CLASS: u32 = 0;
pub const SYSTEM_MODULE_INFORMATION_CLASS: u32 = 11;
/// `SystemPageFileInformation`: linked list of active paging files.
pub const SYSTEM_PAGEFILE_INFORMATION_CLASS: u32 = 18;
/// `SystemFileCacheInformation`: the size of the file cache.
pub const SYSTEM_FILECACHE_INFORMATION_CLASS: u32 = 21;
pub const SYSTEM_KERNEL_DEBUGGER_INFORMATION_CLASS: u32 = 35;
/// `SystemRecommendedSharedDataAlignment`: a ULONG giving the preferred
/// byte alignment for data shared by processors.
pub const SYSTEM_RECOMMENDED_SHARED_DATA_ALIGNMENT_CLASS: u32 = 58;

/// `SYSTEM_PAGEFILE_INFORMATION` (`SystemPageFileInformation`, class 18).
///
/// Entries form a variable-length linked list inside the caller's output
/// buffer (`NextEntryOffset == 0` on the last entry); the NUL-terminated UTF-16
/// `PageFileName` buffer immediately follows the fixed 32-byte header.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SYSTEM_PAGEFILE_INFORMATION {
    pub NextEntryOffset: u32,
    pub TotalSize: u32,
    pub TotalInUse: u32,
    pub PeakUsage: u32,
    pub PageFileName: crate::io::UNICODE_STRING,
}

const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<SYSTEM_PAGEFILE_INFORMATION>() == 0x20);
    assert!(offset_of!(SYSTEM_PAGEFILE_INFORMATION, NextEntryOffset) == 0x00);
    assert!(offset_of!(SYSTEM_PAGEFILE_INFORMATION, TotalSize) == 0x04);
    assert!(offset_of!(SYSTEM_PAGEFILE_INFORMATION, TotalInUse) == 0x08);
    assert!(offset_of!(SYSTEM_PAGEFILE_INFORMATION, PeakUsage) == 0x0C);
    assert!(offset_of!(SYSTEM_PAGEFILE_INFORMATION, PageFileName) == 0x10);
};

/// `SYSTEM_FILECACHE_INFORMATION` (`SystemFileCacheInformation`, class 21).
/// The three sizes are in bytes; everything else that counts memory, in pages.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SYSTEM_FILECACHE_INFORMATION {
    pub CurrentSize: usize,
    pub PeakSize: usize,
    pub PageFaultCount: u32,
    pub MinimumWorkingSet: usize,
    pub MaximumWorkingSet: usize,
    pub CurrentSizeIncludingTransitionInPages: usize,
    pub PeakSizeIncludingTransitionInPages: usize,
    pub TransitionRePurposeCount: u32,
    pub Flags: u32,
}

const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<SYSTEM_FILECACHE_INFORMATION>() == 0x40);
    assert!(offset_of!(SYSTEM_FILECACHE_INFORMATION, PageFaultCount) == 0x10);
    assert!(offset_of!(SYSTEM_FILECACHE_INFORMATION, MinimumWorkingSet) == 0x18);
    assert!(offset_of!(SYSTEM_FILECACHE_INFORMATION, MaximumWorkingSet) == 0x20);
    assert!(
        offset_of!(
            SYSTEM_FILECACHE_INFORMATION,
            CurrentSizeIncludingTransitionInPages
        ) == 0x28
    );
    assert!(
        offset_of!(
            SYSTEM_FILECACHE_INFORMATION,
            PeakSizeIncludingTransitionInPages
        ) == 0x30
    );
    assert!(offset_of!(SYSTEM_FILECACHE_INFORMATION, TransitionRePurposeCount) == 0x38);
    assert!(offset_of!(SYSTEM_FILECACHE_INFORMATION, Flags) == 0x3C);
};
pub const SYSTEM_ISOLATED_USER_MODE_INFORMATION_CLASS: u32 = 165;
/// `SystemHypervisorInformation`: 16 bytes of Hyper-V enlightenment flags
/// (`HvlQueryEnlightenmentInfo`).
pub const SYSTEM_HYPERVISOR_INFORMATION_CLASS: u32 = 91;
pub const SYSTEM_HYPERVISOR_INFORMATION_SIZE: usize = 16;
/// `SystemCodeIntegrityInformation`: answered by `ci.dll`; without it
/// `ntoskrnl` returns `STATUS_UNSUCCESSFUL`.
pub const SYSTEM_CODEINTEGRITY_INFORMATION_CLASS: u32 = 103;
/// `SystemBootGraphicsInformation`: 32 bytes (`BgkQueryBootGraphicsInformation`).
pub const SYSTEM_BOOT_GRAPHICS_INFORMATION_CLASS: u32 = 126;
pub const SYSTEM_BOOT_GRAPHICS_INFORMATION_SIZE: usize = 0x20;

/// `SYSTEM_BOOT_GRAPHICS_INFORMATION` (`SystemBootGraphicsInformation`, class 126).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SYSTEM_BOOT_GRAPHICS_INFORMATION {
    pub FrameBuffer: i64,
    pub Width: u32,
    pub Height: u32,
    pub PixelStride: u32,
    pub Flags: u32,
    pub Format: u32,
    pub DisplayRotation: u32,
}

const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<SYSTEM_BOOT_GRAPHICS_INFORMATION>() == SYSTEM_BOOT_GRAPHICS_INFORMATION_SIZE);
    assert!(offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, FrameBuffer) == 0x00);
    assert!(offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, Width) == 0x08);
    assert!(offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, Height) == 0x0C);
    assert!(offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, PixelStride) == 0x10);
    assert!(offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, Flags) == 0x14);
    assert!(offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, Format) == 0x18);
    assert!(offset_of!(SYSTEM_BOOT_GRAPHICS_INFORMATION, DisplayRotation) == 0x1C);
};
/// `SystemPoolZeroingInformation`: 1 byte (`BOOLEAN`, non-zero when pool
/// zeroing is active).
pub const SYSTEM_POOL_ZEROING_INFORMATION_CLASS: u32 = 227;

/// `SystemRegisterFirmwareTableInformationHandler`, which
/// `ZwSetSystemInformation` takes.
pub const SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS: u32 = 75;
/// `SystemFirmwareTableInformation`: query a registered firmware table
/// provider (`ExpGetSystemFirmwareTableInformation`).
pub const SYSTEM_FIRMWARE_TABLE_INFORMATION_CLASS: u32 = 76;
/// `SystemModuleInformationEx`: array of `RTL_PROCESS_MODULE_INFORMATION_EX`
/// terminated by a zero `NextOffset` entry.
pub const SYSTEM_MODULE_INFORMATION_EX_CLASS: u32 = 77;
/// Header size of `SYSTEM_FIRMWARE_TABLE_INFORMATION`.
pub const SYSTEM_FIRMWARE_TABLE_INFORMATION_HEADER: usize = 0x10;

/// `SYSTEM_FIRMWARE_TABLE_HANDLER`: a driver registers (`Register` non-zero)
/// or unregisters the routine that serves firmware tables of one provider,
/// named by a four-character signature (`acpi.sys` contract; verified against
/// Windows 10 19041/19045 public PDB symbols).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SYSTEM_FIRMWARE_TABLE_HANDLER {
    pub ProviderSignature: u32,
    pub Register: u8,
    pub FirmwareTableHandler: *mut c_void,
    pub DriverObject: *mut c_void,
}

const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<SYSTEM_FIRMWARE_TABLE_HANDLER>() == 0x18);
    assert!(offset_of!(SYSTEM_FIRMWARE_TABLE_HANDLER, Register) == 0x04);
    assert!(offset_of!(SYSTEM_FIRMWARE_TABLE_HANDLER, FirmwareTableHandler) == 0x08);
    assert!(offset_of!(SYSTEM_FIRMWARE_TABLE_HANDLER, DriverObject) == 0x10);
};

/// `SYSTEM_BASIC_INFORMATION`.
#[repr(C)]
pub struct SYSTEM_BASIC_INFORMATION {
    pub Reserved: u32,
    pub TimerResolution: u32,
    pub PageSize: u32,
    pub NumberOfPhysicalPages: u32,
    pub LowestPhysicalPageNumber: u32,
    pub HighestPhysicalPageNumber: u32,
    pub AllocationGranularity: u32,
    pub MinimumUserModeAddress: usize,
    pub MaximumUserModeAddress: usize,
    pub ActiveProcessorsAffinityMask: usize,
    pub NumberOfProcessors: i8,
}

/// `SYSTEM_KERNEL_DEBUGGER_INFORMATION`.
#[repr(C)]
pub struct SYSTEM_KERNEL_DEBUGGER_INFORMATION {
    pub KernelDebuggerEnabled: u8,
    pub KernelDebuggerNotPresent: u8,
}

/// The size of `SYSTEM_ISOLATED_USER_MODE_INFORMATION`: bits about the
/// secure kernel, then spare bytes.
pub const SYSTEM_ISOLATED_USER_MODE_INFORMATION_SIZE: usize = 0x10;

/// The length of a module's path in the two structures below.
pub const MODULE_PATH_LENGTH: usize = 256;

/// `RTL_PROCESS_MODULE_INFORMATION`: one loaded image, as class 11
/// reports it. The array of them follows a count
/// ([`RTL_PROCESS_MODULES_HEADER`] bytes in).
#[repr(C)]
pub struct RTL_PROCESS_MODULE_INFORMATION {
    pub Section: *mut c_void,
    pub MappedBase: *mut c_void,
    pub ImageBase: *mut c_void,
    pub ImageSize: u32,
    pub Flags: u32,
    pub LoadOrderIndex: u16,
    pub InitOrderIndex: u16,
    pub LoadCount: u16,
    pub OffsetToFileName: u16,
    pub FullPathName: [u8; MODULE_PATH_LENGTH],
}

/// Where the modules begin in `RTL_PROCESS_MODULES`: after the count
/// and its padding.
pub const RTL_PROCESS_MODULES_HEADER: usize = 8;

/// `RTL_PROCESS_MODULE_INFORMATION_EX`: one loaded image as class 77
/// (`SystemModuleInformationEx`) reports it, terminated by an entry whose
/// `NextOffset` is zero.
#[repr(C)]
pub struct RTL_PROCESS_MODULE_INFORMATION_EX {
    pub NextOffset: u16,
    pub BaseInfo: RTL_PROCESS_MODULE_INFORMATION,
    pub ImageChecksum: u32,
    pub TimeDateStamp: u32,
    pub DefaultBase: *mut c_void,
}

const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<RTL_PROCESS_MODULE_INFORMATION_EX>() == 0x140);
    assert!(offset_of!(RTL_PROCESS_MODULE_INFORMATION_EX, NextOffset) == 0x00);
    assert!(offset_of!(RTL_PROCESS_MODULE_INFORMATION_EX, BaseInfo) == 0x08);
    assert!(offset_of!(RTL_PROCESS_MODULE_INFORMATION_EX, ImageChecksum) == 0x130);
    assert!(offset_of!(RTL_PROCESS_MODULE_INFORMATION_EX, TimeDateStamp) == 0x134);
    assert!(offset_of!(RTL_PROCESS_MODULE_INFORMATION_EX, DefaultBase) == 0x138);
};

/// `AUX_MODULE_EXTENDED_INFO`: one loaded image, as
/// `RtlQueryModuleInformation` reports it. `AUX_MODULE_BASIC_INFO` is
/// its first field alone.
#[repr(C)]
pub struct AUX_MODULE_EXTENDED_INFO {
    pub ImageBase: *mut c_void,
    pub ImageSize: u32,
    pub FileNameOffset: u16,
    pub FullPathName: [u8; MODULE_PATH_LENGTH],
}

/// `SYSTEM_INFORMATION_CLASS`: the classes of
/// `NtQuerySystemInformationEx` NK answers.
pub const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
pub const SYSTEM_LOGICAL_PROCESSOR_AND_GROUP_INFORMATION_CLASS: u32 = 107;
pub const SYSTEM_INTERRUPT_STEERING_INFORMATION_CLASS: u32 = 180;

/// [`SYSTEM_PROCESS_INFORMATION`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation)
/// (Windows 10 64-bit layout, `0x100` bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SYSTEM_PROCESS_INFORMATION {
    pub NextEntryOffset: u32,
    pub NumberOfThreads: u32,
    pub WorkingSetPrivateSize: i64,
    pub HardFaultCount: u32,
    pub NumberOfThreadsHighWatermark: u32,
    pub CycleTime: u64,
    pub CreateTime: i64,
    pub UserTime: i64,
    pub KernelTime: i64,
    pub ImageName: crate::io::UNICODE_STRING,
    pub BasePriority: i32,
    pub _pad0: u32,
    pub UniqueProcessId: *mut c_void,
    pub InheritedFromUniqueProcessId: *mut c_void,
    pub HandleCount: u32,
    pub SessionId: u32,
    pub UniqueProcessKey: usize,
    pub PeakVirtualSize: usize,
    pub VirtualSize: usize,
    pub PageFaultCount: u32,
    pub _pad1: u32,
    pub PeakWorkingSetSize: usize,
    pub WorkingSetSize: usize,
    pub QuotaPeakPagedPoolUsage: usize,
    pub QuotaPagedPoolUsage: usize,
    pub QuotaPeakNonPagedPoolUsage: usize,
    pub QuotaNonPagedPoolUsage: usize,
    pub PagefileUsage: usize,
    pub PeakPagefileUsage: usize,
    pub PrivatePageCount: usize,
    pub ReadOperationCount: i64,
    pub WriteOperationCount: i64,
    pub OtherOperationCount: i64,
    pub ReadTransferCount: i64,
    pub WriteTransferCount: i64,
    pub OtherTransferCount: i64,
}

/// [`SYSTEM_THREAD_INFORMATION`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation)
/// (Windows 10 64-bit layout, `0x50` bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SYSTEM_THREAD_INFORMATION {
    pub KernelTime: i64,
    pub UserTime: i64,
    pub CreateTime: i64,
    pub WaitTime: u32,
    pub _pad0: u32,
    pub StartAddress: *mut c_void,
    pub UniqueProcess: *mut c_void,
    pub UniqueThread: *mut c_void,
    pub Priority: i32,
    pub BasePriority: i32,
    pub ContextSwitches: u32,
    pub ThreadState: u32,
    pub WaitReason: u32,
    pub _pad1: u32,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<SYSTEM_PROCESS_INFORMATION>() == 0x100);
    assert!(offset_of!(SYSTEM_PROCESS_INFORMATION, ImageName) == 0x38);
    assert!(offset_of!(SYSTEM_PROCESS_INFORMATION, UniqueProcessId) == 0x50);
    assert!(offset_of!(SYSTEM_PROCESS_INFORMATION, InheritedFromUniqueProcessId) == 0x58);
    assert!(offset_of!(SYSTEM_PROCESS_INFORMATION, HandleCount) == 0x60);
    assert!(offset_of!(SYSTEM_PROCESS_INFORMATION, SessionId) == 0x64);
    assert!(size_of::<SYSTEM_THREAD_INFORMATION>() == 0x50);
    assert!(offset_of!(SYSTEM_THREAD_INFORMATION, UniqueProcess) == 0x28);
    assert!(offset_of!(SYSTEM_THREAD_INFORMATION, UniqueThread) == 0x30);
};

/// `LOGICAL_PROCESSOR_RELATIONSHIP`: the relationships NK states.
pub const RELATION_PROCESSOR_CORE: u32 = 0;
pub const RELATION_NUMA_NODE: u32 = 1;
pub const RELATION_CACHE: u32 = 2;
pub const RELATION_PROCESSOR_PACKAGE: u32 = 3;
pub const RELATION_GROUP: u32 = 4;
pub const RELATION_ALL: u32 = 0xFFFF;

/// `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` for a core or a package:
/// the header and a `PROCESSOR_RELATIONSHIP` of one group.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PROCESSOR_RELATIONSHIP_ENTRY {
    pub Relationship: u32,
    pub Size: u32,
    pub Flags: u8,
    pub EfficiencyClass: u8,
    pub Reserved: [u8; 20],
    pub GroupCount: u16,
    pub GroupMask: crate::interrupt::GROUP_AFFINITY,
}

/// [`SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX`](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-system_logical_processor_information_ex)
/// for a NUMA node: the header and a `NUMA_NODE_RELATIONSHIP`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NUMA_NODE_RELATIONSHIP_ENTRY {
    pub Relationship: u32,
    pub Size: u32,
    pub NodeNumber: u32,
    pub Reserved: [u8; 20],
    pub GroupMask: crate::interrupt::GROUP_AFFINITY,
}

/// [`PROCESSOR_GROUP_INFO`](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-processor_group_info):
/// one entry in `GROUP_RELATIONSHIP.GroupInfo[]`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PROCESSOR_GROUP_INFO {
    pub MaximumProcessorCount: u8,
    pub ActiveProcessorCount: u8,
    pub Reserved: [u8; 38],
    pub ActiveProcessorMask: usize,
}

/// Header of a `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` `RelationGroup`
/// record, followed by `ActiveGroupCount` contiguous [`PROCESSOR_GROUP_INFO`]
/// entries.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GROUP_RELATIONSHIP_HEADER {
    pub Relationship: u32,
    pub Size: u32,
    pub MaximumGroupCount: u16,
    pub ActiveGroupCount: u16,
    pub Reserved: [u8; 20],
}

/// `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` for the processor groups:
/// the header and a `GROUP_RELATIONSHIP` of one `PROCESSOR_GROUP_INFO`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GROUP_RELATIONSHIP_ENTRY {
    pub Relationship: u32,
    pub Size: u32,
    pub MaximumGroupCount: u16,
    pub ActiveGroupCount: u16,
    pub Reserved: [u8; 20],
    pub MaximumProcessorCount: u8,
    pub ActiveProcessorCount: u8,
    pub Reserved2: [u8; 38],
    pub ActiveProcessorMask: usize,
}

/// `SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT`: the question of
/// class 180. The answer is a `u32` of flags, the lowest "enabled".
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT {
    pub Gsiv: u32,
    pub ControllerInterrupt: u8,
    pub EdgeInterrupt: u8,
    pub IsPrimaryInterrupt: u8,
    pub TargetAffinity: crate::interrupt::GROUP_AFFINITY,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<PROCESSOR_RELATIONSHIP_ENTRY>() == 0x30);
    assert!(offset_of!(PROCESSOR_RELATIONSHIP_ENTRY, Flags) == 0x08);
    assert!(offset_of!(PROCESSOR_RELATIONSHIP_ENTRY, EfficiencyClass) == 0x09);
    assert!(offset_of!(PROCESSOR_RELATIONSHIP_ENTRY, GroupCount) == 0x1E);
    assert!(offset_of!(PROCESSOR_RELATIONSHIP_ENTRY, GroupMask) == 0x20);
    assert!(size_of::<NUMA_NODE_RELATIONSHIP_ENTRY>() == 0x30);
    assert!(offset_of!(NUMA_NODE_RELATIONSHIP_ENTRY, NodeNumber) == 0x08);
    assert!(offset_of!(NUMA_NODE_RELATIONSHIP_ENTRY, GroupMask) == 0x20);
    assert!(size_of::<PROCESSOR_GROUP_INFO>() == 0x30);
    assert!(offset_of!(PROCESSOR_GROUP_INFO, ActiveProcessorMask) == 0x28);
    assert!(size_of::<GROUP_RELATIONSHIP_HEADER>() == 0x20);
    assert!(offset_of!(GROUP_RELATIONSHIP_HEADER, MaximumGroupCount) == 0x08);
    assert!(offset_of!(GROUP_RELATIONSHIP_HEADER, ActiveGroupCount) == 0x0A);
    assert!(size_of::<GROUP_RELATIONSHIP_ENTRY>() == 0x50);
    assert!(offset_of!(GROUP_RELATIONSHIP_ENTRY, MaximumProcessorCount) == 0x20);
    assert!(offset_of!(GROUP_RELATIONSHIP_ENTRY, ActiveProcessorMask) == 0x48);
    assert!(size_of::<SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT>() == 0x18);
    assert!(offset_of!(SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT, TargetAffinity) == 0x08);
};

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<SYSTEM_BASIC_INFORMATION>() == 0x40);
    assert!(offset_of!(SYSTEM_BASIC_INFORMATION, AllocationGranularity) == 0x18);
    assert!(offset_of!(SYSTEM_BASIC_INFORMATION, MinimumUserModeAddress) == 0x20);
    assert!(offset_of!(SYSTEM_BASIC_INFORMATION, NumberOfProcessors) == 0x38);
    assert!(size_of::<SYSTEM_KERNEL_DEBUGGER_INFORMATION>() == 2);
    assert!(size_of::<RTL_PROCESS_MODULE_INFORMATION>() == 0x128);
    assert!(offset_of!(RTL_PROCESS_MODULE_INFORMATION, ImageBase) == 0x10);
    assert!(offset_of!(RTL_PROCESS_MODULE_INFORMATION, ImageSize) == 0x18);
    assert!(offset_of!(RTL_PROCESS_MODULE_INFORMATION, LoadOrderIndex) == 0x20);
    assert!(offset_of!(RTL_PROCESS_MODULE_INFORMATION, OffsetToFileName) == 0x26);
    assert!(offset_of!(RTL_PROCESS_MODULE_INFORMATION, FullPathName) == 0x28);
    assert!(size_of::<AUX_MODULE_EXTENDED_INFO>() == 0x110);
    assert!(offset_of!(AUX_MODULE_EXTENDED_INFO, ImageSize) == 0x08);
    assert!(offset_of!(AUX_MODULE_EXTENDED_INFO, FileNameOffset) == 0x0C);
    assert!(offset_of!(AUX_MODULE_EXTENDED_INFO, FullPathName) == 0x0E);
};

/// `SystemEntropyInterruptTimingInformation`, which
/// `ZwSetSystemInformation` takes: a driver's routine for the times of
/// interrupts ([`SYSTEM_ENTROPY_TIMING_INFORMATION`]).
pub const SYSTEM_ENTROPY_INTERRUPT_TIMING_INFORMATION_CLASS: u32 = 0x83;

/// What class 0x83 takes, as `cng.sys` builds it and the pinned
/// kernel's `NtSetSystemInformation` reads it: the routine given each
/// full half of a processor's timing buffer, the routine run once for
/// each processor's state when it registers, and their context.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SYSTEM_ENTROPY_TIMING_INFORMATION {
    pub EntropyRoutine: *mut c_void,
    pub InitializationRoutine: *mut c_void,
    pub InitializationContext: *mut c_void,
}

const _: () = assert!(size_of::<SYSTEM_ENTROPY_TIMING_INFORMATION>() == 0x18);

/// `SystemBootEntropyInformation`: the entropy the loader gathered, for
/// `cng.sys`. Answered once, in kernel mode, into a buffer of exactly
/// [`SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE`] bytes.
pub const SYSTEM_BOOT_ENTROPY_INFORMATION_CLASS: u32 = 0x75;

/// What class 0x75 returns: the head of [`BOOT_ENTROPY_LDR_RESULT`], up
/// to and including `SeedBytesForCng`, matching the exact buffer size
/// `cng.sys`'s `GetBootEntropy` passes (`lib/ntabi/pdb.rs`).
pub const SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE: usize =
    core::mem::offset_of!(BOOT_ENTROPY_LDR_RESULT, RngBytesForNtoskrnl);

/// `BOOT_ENTROPY_SOURCE_ID`: each source of boot entropy, which is also
/// its record's place in [`BOOT_ENTROPY_LDR_RESULT::EntropySourceResult`]
/// plus one (Windows 10 19041/19045 public PDB symbols).
pub const BOOT_ENTROPY_SOURCE_NONE: u32 = 0;
pub const BOOT_ENTROPY_SOURCE_SEEDFILE: u32 = 1;
pub const BOOT_ENTROPY_SOURCE_EXTERNAL: u32 = 2;
pub const BOOT_ENTROPY_SOURCE_TPM: u32 = 3;
pub const BOOT_ENTROPY_SOURCE_RDRAND: u32 = 4;
pub const BOOT_ENTROPY_SOURCE_TIME: u32 = 5;
pub const BOOT_ENTROPY_SOURCE_ACPI_OEM0: u32 = 6;
pub const BOOT_ENTROPY_SOURCE_UEFI: u32 = 7;
pub const BOOT_ENTROPY_SOURCE_CNG: u32 = 8;
pub const BOOT_ENTROPY_SOURCE_TCB_TPM: u32 = 9;
pub const BOOT_ENTROPY_SOURCE_TCB_RDRAND: u32 = 10;
/// `BootMaxEntropySources`: the number of records.
pub const BOOT_MAX_ENTROPY_SOURCES: usize = 10;

/// `BOOT_ENTROPY_SOURCE_RESULT_CODE`: what became of a source.
pub const BOOT_ENTROPY_SOURCE_STRUCTURE_UNINITIALIZED: u32 = 0;
pub const BOOT_ENTROPY_SOURCE_DISABLED_BY_POLICY: u32 = 1;
pub const BOOT_ENTROPY_SOURCE_NOT_PRESENT: u32 = 2;
pub const BOOT_ENTROPY_SOURCE_ERROR: u32 = 3;
pub const BOOT_ENTROPY_SOURCE_SUCCESS: u32 = 4;

/// The most entropy one source's record holds.
pub const BOOT_ENTROPY_SOURCE_DATA_SIZE: usize = 64;

/// `BOOT_ENTROPY_SOURCE_LDR_RESULT`: one source's record.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BOOT_ENTROPY_SOURCE_LDR_RESULT {
    /// `BOOT_ENTROPY_SOURCE_*`.
    pub SourceId: u32,
    pub Policy: u64,
    /// `BOOT_ENTROPY_SOURCE_*` result code.
    pub ResultCode: u32,
    pub ResultStatus: i32,
    pub Time: u64,
    pub EntropyLength: u32,
    pub EntropyData: [u8; BOOT_ENTROPY_SOURCE_DATA_SIZE],
}

/// `BOOT_ENTROPY_LDR_RESULT`: what Windows' loader hands the kernel of
/// the entropy it gathered (the loader block extension's
/// `BootEntropyResult`). NK's loader hands over the same block
/// (`lib::bootinfo`); the kernel copies its head out for class 0x75.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BOOT_ENTROPY_LDR_RESULT {
    pub maxEntropySources: u32,
    pub EntropySourceResult: [BOOT_ENTROPY_SOURCE_LDR_RESULT; BOOT_MAX_ENTROPY_SOURCES],
    pub SeedBytesForCng: [u8; 48],
    pub RngBytesForNtoskrnl: [u8; 1024],
    pub KdEntropy: [u8; 32],
}

const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<BOOT_ENTROPY_SOURCE_LDR_RESULT>() == 104);
    assert!(offset_of!(BOOT_ENTROPY_SOURCE_LDR_RESULT, Policy) == 8);
    assert!(offset_of!(BOOT_ENTROPY_SOURCE_LDR_RESULT, ResultCode) == 16);
    assert!(offset_of!(BOOT_ENTROPY_SOURCE_LDR_RESULT, ResultStatus) == 20);
    assert!(offset_of!(BOOT_ENTROPY_SOURCE_LDR_RESULT, Time) == 24);
    assert!(offset_of!(BOOT_ENTROPY_SOURCE_LDR_RESULT, EntropyLength) == 32);
    assert!(offset_of!(BOOT_ENTROPY_SOURCE_LDR_RESULT, EntropyData) == 36);
    assert!(size_of::<BOOT_ENTROPY_LDR_RESULT>() == 2152);
    assert!(offset_of!(BOOT_ENTROPY_LDR_RESULT, EntropySourceResult) == 8);
    assert!(offset_of!(BOOT_ENTROPY_LDR_RESULT, SeedBytesForCng) == 0x418);
    assert!(offset_of!(BOOT_ENTROPY_LDR_RESULT, RngBytesForNtoskrnl) == 0x448);
    assert!(offset_of!(BOOT_ENTROPY_LDR_RESULT, KdEntropy) == 0x848);
    assert!(SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE == 0x448);
};

impl BOOT_ENTROPY_LDR_RESULT {
    /// A block of no sources and no bytes.
    pub const fn zeroed() -> Self {
        const NONE: BOOT_ENTROPY_SOURCE_LDR_RESULT = BOOT_ENTROPY_SOURCE_LDR_RESULT {
            SourceId: 0,
            Policy: 0,
            ResultCode: 0,
            ResultStatus: 0,
            Time: 0,
            EntropyLength: 0,
            EntropyData: [0; BOOT_ENTROPY_SOURCE_DATA_SIZE],
        };
        Self {
            maxEntropySources: 0,
            EntropySourceResult: [NONE; BOOT_MAX_ENTROPY_SOURCES],
            SeedBytesForCng: [0; 48],
            RngBytesForNtoskrnl: [0; 1024],
            KdEntropy: [0; 32],
        }
    }
}

/// `SYSTEM_GDI_DRIVER_INFORMATION`: input/output block for
/// `SystemLoadGdiDriverInformation` (26) and
/// `SystemLoadGdiDriverInSystemSpace` (54).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SYSTEM_GDI_DRIVER_INFORMATION {
    pub DriverName: crate::io::UNICODE_STRING,
    pub ImageAddress: *mut c_void,
    pub SectionPointer: *mut c_void,
    pub EntryPoint: *mut c_void,
    pub ExportSectionPointer: *mut c_void,
    pub ImageLength: u32,
    pub _pad: u32,
}

/// `SYSTEM_THREAD_CID_PRIORITY_INFORMATION`: input block for
/// `SystemThreadPriorityClientIdInformation` (82).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SYSTEM_THREAD_CID_PRIORITY_INFORMATION {
    pub ClientId: crate::user::CLIENT_ID,
    pub Priority: i32,
    pub _pad: u32,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<SYSTEM_GDI_DRIVER_INFORMATION>() == 0x38);
    assert!(offset_of!(SYSTEM_GDI_DRIVER_INFORMATION, DriverName) == 0x00);
    assert!(offset_of!(SYSTEM_GDI_DRIVER_INFORMATION, ImageAddress) == 0x10);
    assert!(offset_of!(SYSTEM_GDI_DRIVER_INFORMATION, SectionPointer) == 0x18);
    assert!(offset_of!(SYSTEM_GDI_DRIVER_INFORMATION, EntryPoint) == 0x20);
    assert!(offset_of!(SYSTEM_GDI_DRIVER_INFORMATION, ExportSectionPointer) == 0x28);
    assert!(offset_of!(SYSTEM_GDI_DRIVER_INFORMATION, ImageLength) == 0x30);
    assert!(size_of::<SYSTEM_THREAD_CID_PRIORITY_INFORMATION>() == 0x18);
    assert!(offset_of!(SYSTEM_THREAD_CID_PRIORITY_INFORMATION, ClientId) == 0x00);
    assert!(offset_of!(SYSTEM_THREAD_CID_PRIORITY_INFORMATION, Priority) == 0x10);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_entropy_ldr_result_zeroed_clears_all_fields() {
        let res = BOOT_ENTROPY_LDR_RESULT::zeroed();
        assert_eq!(res.maxEntropySources, 0);
        assert_eq!(res.EntropySourceResult.len(), BOOT_MAX_ENTROPY_SOURCES);
        assert!(res.EntropySourceResult.iter().all(|s| {
            s.SourceId == 0
                && s.Policy == 0
                && s.ResultCode == 0
                && s.ResultStatus == 0
                && s.Time == 0
                && s.EntropyLength == 0
                && s.EntropyData == [0; BOOT_ENTROPY_SOURCE_DATA_SIZE]
        }));
        assert_eq!(res.SeedBytesForCng, [0; 48]);
        assert_eq!(res.RngBytesForNtoskrnl, [0; 1024]);
        assert_eq!(res.KdEntropy, [0; 32]);
    }
}
