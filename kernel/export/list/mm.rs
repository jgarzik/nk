//! Exports implemented in `kernel/mm`.

use super::super::{Export, NT, State};
use crate::mm;

pub(in crate::export) static EXPORTS: &[Export] = &[
    export!(
        Implemented,
        mm::contig::MmAllocateContiguousMemorySpecifyCache
    ),
    export!(Implemented, mm::contig::MmAllocateContiguousNodeMemory),
    export!(Implemented, mm::contig::MmFreeContiguousMemory),
    export!(Implemented, mm::contig::MmFreeContiguousMemorySpecifyCache),
    export!(Implemented, mm::contig::MmAllocateNonCachedMemory),
    export!(Implemented, mm::contig::MmFreeNonCachedMemory),
    export!(Implemented, mm::flush::MmCanFileBeTruncated),
    export!(Implemented, mm::flush::MmDoesFileHaveUserWritableReferences),
    export!(Implemented, mm::flush::MmFlushImageSection),
    export!(Implemented, mm::flush::MmMdlPageContentsState),
    export!(Implemented, mm::flush::MmQuerySystemSize),
    export!(Implemented, mm::io::MmGetPhysicalAddress),
    export!(Implemented, mm::io::MmGetVirtualForPhysical),
    export!(Implemented, mm::io::MmMapIoSpaceEx),
    export!(Implemented, mm::io::MmUnmapIoSpace),
    export!(Partial, mm::pool::ExAllocatePool2),
    export!(Implemented, mm::pool::ExAllocatePoolWithQuotaTag),
    export!(Implemented, mm::pool::ExAllocatePoolWithTag),
    export!(Implemented, mm::pool::ExAllocatePoolWithTagPriority),
    export!(Implemented, mm::pool::ExFreePool),
    export!(Implemented, mm::pool::ExFreePoolWithTag),
    export_variable!(
        Implemented,
        "MmUserProbeAddress",
        mm::user::MmUserProbeAddress
    ),
    export_variable!(
        Implemented,
        "MmHighestUserAddress",
        mm::user::MmHighestUserAddress
    ),
    export_variable!(Implemented, "MmBadPointer", mm::user::MmBadPointer),
    export_variable!(
        Implemented,
        "MmSystemRangeStart",
        mm::user::MmSystemRangeStart
    ),
    export!(Implemented, mm::pool::ExAllocatePool),
    export!(Partial, mm::cache::MmPrefetchPages),
    export!(Implemented, mm::vm::NtFreeVirtualMemory),
    export!(Implemented, crate::svc::zw::ZwAllocateVirtualMemory),
    export!(Implemented, crate::svc::zw::ZwFreeVirtualMemory),
    export!(Partial, crate::svc::zw::ZwQueryVirtualMemory),
    export!(Implemented, mm::view::MmCreateSection),
    export!(Implemented, mm::view::MmMapViewOfSection),
    export!(Implemented, mm::view::MmUnmapViewOfSection),
    export!(Implemented, mm::session::MmMapViewInSessionSpace),
    export!(Implemented, mm::session::MmMapViewInSessionSpaceEx),
    export!(Implemented, mm::session::MmUnmapViewInSessionSpace),
    export!(Implemented, mm::session::MmCommitSessionMappedView),
    export!(Implemented, mm::session::MmMapViewInSystemSpace),
    export!(Implemented, mm::session::MmUnmapViewInSystemSpace),
    export!(Partial, crate::svc::zw::ZwCreateSection),
    export!(Implemented, crate::svc::zw::ZwOpenSection),
    export!(Implemented, crate::svc::zw::ZwQuerySection),
    export!(Partial, crate::svc::zw::ZwMapViewOfSection),
    export!(Implemented, crate::svc::zw::ZwUnmapViewOfSection),
    export!(Implemented, mm::MmGetPhysicalMemoryRanges),
    export!(Partial, mm::session::MmMapViewInSystemSpaceEx),
    export!(Partial, mm::vm::MmSecureVirtualMemory),
    export!(Implemented, mm::vm::MmUnsecureVirtualMemory),
    export!(Partial, mm::vm::MmRotatePhysicalView),
    export!(Implemented, mm::MmLoadSystemImage),
    export!(Implemented, mm::MmUnloadSystemImage),
    export!(Implemented, mm::MmPrefetchVirtualAddresses),
    export!(Partial, crate::svc::zw::ZwSetInformationVirtualMemory),
];
