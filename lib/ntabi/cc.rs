//! What file systems hand the cache manager (`ntifs.h`), plus the
//! driver-visible header offsets of `_SHARED_CACHE_MAP` (e.g. WDK
//! `CcGetFileSizePointer(FO)` at `+0x08` and `ValidDataLength` at `+0x28`)
//! and `_PRIVATE_CACHE_MAP` (`FileObject` at `+0x08`), verified against
//! `ntkrnlmp.pdb`.

/// Node type codes of `_SHARED_CACHE_MAP` and `_PRIVATE_CACHE_MAP`.
pub const CACHE_NTC_SHARED_CACHE_MAP: u16 = 0x02FD;
pub const CACHE_NTC_PRIVATE_CACHE_MAP: u16 = 0x02FE;

/// Driver-visible header offsets of Windows `_SHARED_CACHE_MAP` (verified
/// against `ntkrnlmp.pdb`).
pub const SHARED_CACHE_MAP_OPEN_COUNT_OFFSET: usize = 0x04;
pub const SHARED_CACHE_MAP_FILE_SIZE_OFFSET: usize = 0x08;
pub const SHARED_CACHE_MAP_SECTION_SIZE_OFFSET: usize = 0x20;
pub const SHARED_CACHE_MAP_VALID_DATA_LENGTH_OFFSET: usize = 0x28;
pub const SHARED_CACHE_MAP_VALID_DATA_GOAL_OFFSET: usize = 0x30;

/// Driver-visible header offsets and size of Windows `_PRIVATE_CACHE_MAP`
/// (verified against `ntkrnlmp.pdb`).
pub const PRIVATE_CACHE_MAP_READ_AHEAD_MASK_OFFSET: usize = 0x04;
pub const PRIVATE_CACHE_MAP_FILE_OBJECT_OFFSET: usize = 0x08;
pub const PRIVATE_CACHE_MAP_ABI_SIZE: usize = 0x78;

use crate::DriverFn;
use crate::ke::KEVENT;
use core::ffi::c_void;

/// [`PUBLIC_BCB`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_public_bcb):
/// driver-visible header prefix of a cache manager Buffer Control Block (`BCB`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PUBLIC_BCB {
    pub NodeTypeCode: i16,
    pub NodeByteSize: i16,
    pub MappedLength: u32,
    pub MappedFileOffset: i64,
}

/// [`CC_FILE_SIZES`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_cc_file_sizes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CC_FILE_SIZES {
    pub AllocationSize: i64,
    pub FileSize: i64,
    pub ValidDataLength: i64,
}

/// `AcquireForLazyWrite` and `AcquireForReadAhead`: take the file's
/// resources for the cache manager's own I/O.
pub type ACQUIRE_FOR_CC = unsafe extern "C" fn(context: *mut c_void, wait: u8) -> u8;
/// `ReleaseFromLazyWrite` and `ReleaseFromReadAhead`.
pub type RELEASE_FROM_CC = unsafe extern "C" fn(context: *mut c_void);

/// [`CACHE_MANAGER_CALLBACKS`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_cache_manager_callbacks):
/// the file system's routines `CcInitializeCacheMap` is given, which the
/// cache manager keeps a pointer to.
#[repr(C)]
pub struct CACHE_MANAGER_CALLBACKS {
    pub AcquireForLazyWrite: DriverFn<ACQUIRE_FOR_CC>,
    pub ReleaseFromLazyWrite: DriverFn<RELEASE_FROM_CC>,
    pub AcquireForReadAhead: DriverFn<ACQUIRE_FOR_CC>,
    pub ReleaseFromReadAhead: DriverFn<RELEASE_FROM_CC>,
}

/// `PASYNC_READ_COMPLETION_CALLBACK` (`ntifs.h`): what `CcAsyncCopyRead`
/// calls, with [`CC_ASYNC_READ_CONTEXT::Context`], once the read is done
/// and the caller's status block holds its result.
pub type ASYNC_READ_COMPLETION_CALLBACK = unsafe extern "C" fn(context: *mut c_void) -> u8;

/// [`CC_ASYNC_READ_CONTEXT`](https://microsoft.github.io/windows-docs-rs/doc/windows/Wdk/Storage/FileSystem/struct.CC_ASYNC_READ_CONTEXT.html)
/// (`ntifs.h`): how a file system asks `CcAsyncCopyRead` to tell it the
/// read is done. It is the file system's memory: NK copies it out and
/// keeps no pointer to it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CC_ASYNC_READ_CONTEXT {
    pub CompletionRoutine: Option<ASYNC_READ_COMPLETION_CALLBACK>,
    pub Context: *mut c_void,
    /// The caller's buffer, locked, for a read finished in another
    /// address space.
    pub Mdl: *mut crate::io::MDL,
    pub RequestorMode: i8,
    pub NestingLevel: u32,
}

/// `CACHE_UNINITIALIZE_EVENT`: what `CcUninitializeCacheMap` signals once
/// the file's shared cache map is deleted.
#[repr(C)]
pub struct CACHE_UNINITIALIZE_EVENT {
    pub Next: *mut CACHE_UNINITIALIZE_EVENT,
    pub Event: KEVENT,
}

/// `FILE_OBJECT.Flags` the cache manager and the fast I/O paths read and
/// set.
pub const FO_WRITE_THROUGH: u32 = 0x0000_0010;
pub const FO_SEQUENTIAL_ONLY: u32 = 0x0000_0020;
pub const FO_FILE_MODIFIED: u32 = 0x0000_1000;
pub const FO_FILE_SIZE_CHANGED: u32 = 0x0000_2000;
pub const FO_FILE_FAST_IO_READ: u32 = 0x0008_0000;
pub const FO_RANDOM_ACCESS: u32 = 0x0010_0000;

/// `FSRTL_COMMON_FCB_HEADER.Flags2`: the memory manager's modified-page
/// writer may write the stream's pages (without it, a stream file
/// object's are written by the cache manager only).
pub const FSRTL_FLAG2_DO_MODIFIED_WRITE: u8 = 0x01;

/// `CcMapData` flags.
pub const MAP_WAIT: u32 = 0x1;
pub const MAP_NO_READ: u32 = 0x10;
pub const MAP_HIGH_PRIORITY: u32 = 0x40;
/// Undocumented: page-fault clustering is off around the read.
pub const MAP_DISABLE_PAGEFAULT_CLUSTERING: u32 = 0x100;

/// `CcPinRead` and `CcPreparePinWrite` flags.
pub const PIN_WAIT: u32 = 0x1;
pub const PIN_EXCLUSIVE: u32 = 0x2;
pub const PIN_NO_READ: u32 = 0x4;
pub const PIN_IF_BCB: u32 = 0x8;
pub const PIN_CALLER_TRACKS_DIRTY_DATA: u32 = 0x20;
pub const PIN_HIGH_PRIORITY: u32 = 0x40;

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<PUBLIC_BCB>() == 0x10);
    assert!(offset_of!(PUBLIC_BCB, NodeTypeCode) == 0x00);
    assert!(offset_of!(PUBLIC_BCB, NodeByteSize) == 0x02);
    assert!(offset_of!(PUBLIC_BCB, MappedLength) == 0x04);
    assert!(offset_of!(PUBLIC_BCB, MappedFileOffset) == 0x08);
    assert!(size_of::<CC_FILE_SIZES>() == 0x18);
    assert!(offset_of!(CC_FILE_SIZES, FileSize) == 0x08);
    assert!(offset_of!(CC_FILE_SIZES, ValidDataLength) == 0x10);
    assert!(size_of::<CC_ASYNC_READ_CONTEXT>() == 0x20);
    assert!(offset_of!(CC_ASYNC_READ_CONTEXT, Context) == 0x08);
    assert!(offset_of!(CC_ASYNC_READ_CONTEXT, Mdl) == 0x10);
    assert!(offset_of!(CC_ASYNC_READ_CONTEXT, RequestorMode) == 0x18);
    assert!(offset_of!(CC_ASYNC_READ_CONTEXT, NestingLevel) == 0x1C);
    assert!(size_of::<CACHE_MANAGER_CALLBACKS>() == 0x20);
    assert!(offset_of!(CACHE_MANAGER_CALLBACKS, ReleaseFromLazyWrite) == 0x08);
    assert!(offset_of!(CACHE_MANAGER_CALLBACKS, AcquireForReadAhead) == 0x10);
    assert!(offset_of!(CACHE_MANAGER_CALLBACKS, ReleaseFromReadAhead) == 0x18);
    assert!(size_of::<CACHE_UNINITIALIZE_EVENT>() == 0x20);
    assert!(offset_of!(CACHE_UNINITIALIZE_EVENT, Event) == 0x08);
};
