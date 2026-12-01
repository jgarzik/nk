//! The process object (`KPROCESS` inside `EPROCESS`).
//!
//! As with the thread object, drivers built with the public headers
//! treat a process as opaque, while Microsoft's own may read fields in
//! line; NK keeps what it maintains at Windows' offsets. The x86-64
//! offsets are checked against the public symbols of the pinned kernel
//! build (`pdb.rs`); arm64 uses the same numbers, by NK's choice.
//!
//! Only the fields NK maintains are named.

/// Size of `EPROCESS`, which begins with the `KPROCESS`.
pub const EPROCESS_SIZE: usize = 0xA40;

/// `KPROCESS.Header.Type` of a process: `ProcessObject`.
pub const PROCESS_OBJECT: u8 = 3;

/// `KPROCESS.DirectoryTableBase`: physical address of the process's top-level
/// page table (CR3 on x86-64, TTBR0 on arm64).
pub const DIRECTORY_TABLE_BASE: usize = 0x28;
/// `KPROCESS.BasePriority`: one signed byte, the priority a thread of
/// the process has unless it is set apart. The System process's is 8.
pub const BASE_PRIORITY: usize = 0x280;
/// `UniqueProcessId`: the process id, pointer-sized.
pub const UNIQUE_PROCESS_ID: usize = 0x440;
/// `ActiveProcessLinks`: doubly-linked list of live processes.
pub const ACTIVE_PROCESS_LINKS: usize = 0x448;
/// `CreateTime`: when the process was made, as system time.
pub const CREATE_TIME: usize = 0x468;
/// `Token`: the process's primary token, as an `EX_FAST_REF`: a pointer
/// to the token object whose low four bits ([`FAST_REF_COUNT_MASK`])
/// count references handed out in advance.
pub const TOKEN: usize = 0x4B8;
/// `SectionObject`: pointer to the process's primary image section object.
pub const SECTION_OBJECT: usize = 0x518;
/// `SectionBaseAddress`: user-mode base address of the primary image.
pub const SECTION_BASE_ADDRESS: usize = 0x520;
/// `InheritedFromUniqueProcessId`: parent process id, pointer-sized.
pub const INHERITED_FROM_UNIQUE_PROCESS_ID: usize = 0x540;
/// `Peb`: user-mode `PEB` pointer (null for the System process).
pub const PEB: usize = 0x550;
/// `ObjectTable`: pointer to the process's handle table (`HANDLE_TABLE`).
pub const OBJECT_TABLE: usize = 0x570;
/// `ActiveThreads`: number of non-terminated threads in the process.
pub const ACTIVE_THREADS: usize = 0x5F0;
/// `ExitTime`: when the process exited, as system time (0 while alive).
pub const EXIT_TIME: usize = 0x840;
/// `ExitStatus`: process exit status (`STATUS_PENDING` while alive).
pub const EXIT_STATUS: usize = 0x7D4;
/// `VadRoot`: root of the process's VAD tree.
pub const VAD_ROOT: usize = 0x7D8;
/// `DiskCounters`: the process's `PROCESS_DISK_COUNTERS` (bytes read
/// and written, read, write and flush operations), or null.
pub const DISK_COUNTERS: usize = 0x8B8;
/// `Flags2`, whose bits 12 to 14 are `DefaultPagePriority`, the page
/// priority a new thread of the process starts with.
pub const FLAGS2: usize = 0x460;
pub const DEFAULT_PAGE_PRIORITY_SHIFT: u32 = 12;
/// `Flags`, whose bits 27 to 29 are `DefaultIoPriority`, the I/O
/// priority a new thread of the process starts with.
pub const FLAGS: usize = 0x464;
pub const DEFAULT_IO_PRIORITY_SHIFT: u32 = 27;
/// `Flags.Background`: the process runs in background mode.
pub const BACKGROUND: u32 = 1 << 20;
/// The bits of an `EX_FAST_REF` that are a count, not part of the
/// pointer. Objects are 16-byte aligned, so a pointer has them clear.
pub const FAST_REF_COUNT_MASK: usize = 0xF;
/// `Win32Process`: pointer to `win32k` per-process state (`W32PROCESS`).
pub const WIN32_PROCESS: usize = 0x508;
/// `Job`: the job the process is in, or null. The silo a thread of the
/// process is in, unless it is attached to another, is found from
/// here. The System process is in no job.
pub const JOB: usize = 0x510;
/// `Win32WindowStation`: handle to the process's window station.
pub const WIN32_WINDOW_STATION: usize = 0x538;
/// `ServerSilo`: the server silo the process is in, or null.
pub const SERVER_SILO: usize = 0x870;
/// `DxgProcess`: pointer to `dxgkrnl` per-process state (`DXGPROCESS`).
pub const DXG_PROCESS: usize = 0x960;
/// `Win32KFilterSet`: Win32k system-call filter set index.
pub const WIN32K_FILTER_SET: usize = 0x968;
/// `Session`: the session the process is in (an `MM_SESSION_SPACE`), or
/// null for a process in none, which reads as session 0. The System
/// process is in none.
pub const SESSION: usize = 0x558;
/// `QuotaBlock`: what the process's pool and page-file use is charged
/// to. Windows never charges the System process and never looks at its
/// block for that; NK leaves the field null.
pub const QUOTA_BLOCK: usize = 0x568;
/// `ImageFileName`: the image's name, 15 bytes, zero padded.
pub const IMAGE_FILE_NAME: usize = 0x5A8;
pub const IMAGE_FILE_NAME_LEN: usize = 15;

/// The id of the System process, as on Windows.
pub const SYSTEM_PROCESS_ID: u64 = 4;

/// `PROCESS_DEVICEMAP_INFORMATION` query layout (`ProcessDeviceMap`, class 23).
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_snake_case)]
pub struct PROCESS_DEVICEMAP_INFORMATION_QUERY {
    pub DriveMap: u32,
    pub DriveType: [u8; 32],
}

const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<PROCESS_DEVICEMAP_INFORMATION_QUERY>() == 36);
    assert!(offset_of!(PROCESS_DEVICEMAP_INFORMATION_QUERY, DriveMap) == 0);
    assert!(offset_of!(PROCESS_DEVICEMAP_INFORMATION_QUERY, DriveType) == 4);
};
