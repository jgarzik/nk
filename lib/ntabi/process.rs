//! The process object (`KPROCESS` inside `EPROCESS`).
//!
//! As with the thread object, drivers built with the public headers
//! treat a process as opaque, while Microsoft's own may read fields in
//! line; NK keeps what it maintains at Windows' offsets. The x86-64
//! offsets are checked against Windows 10 19041/19045 public PDB symbols
//! (`lib/ntabi/pdb.rs`); arm64 uses the same numbers, by NK's choice.
//!
//! Only the fields NK maintains are named.

use crate::field::Prefix;

/// Size of `EPROCESS`, which begins with the `KPROCESS`.
pub const EPROCESS_SIZE: usize = 0xA40;

/// Marker type for the opaque Windows `EPROCESS` prefix at offset 0 of NK's
/// `Process` object.
pub enum EPROCESS {}

impl Prefix for EPROCESS {
    const SIZE: usize = EPROCESS_SIZE;
}

/// `KPROCESS.Header.Type` of a process: `ProcessObject`.
pub const PROCESS_OBJECT: u8 = 3;

/// [`PS_PROTECTION`](https://learn.microsoft.com/en-us/windows/win32/procthread/zwqueryinformationprocess):
/// a process's protection, one byte: the type in bits 0-2, the audit flag in
/// bit 3, and the signer in bits 4-7 (`_PS_PROTECTION` in Windows 10
/// 19041/19045 public PDB symbols, `lib/ntabi/pdb.rs`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PS_PROTECTION(pub u8);

/// `PS_PROTECTED_TYPE`: not protected.
pub const PS_PROTECTED_TYPE_NONE: u8 = 0;
/// `PS_PROTECTED_TYPE`: protected process light (PPL).
pub const PS_PROTECTED_TYPE_LIGHT: u8 = 1;
/// `PS_PROTECTED_TYPE`: protected process.
pub const PS_PROTECTED_TYPE_PROTECTED: u8 = 2;
/// `PS_PROTECTED_SIGNER`: the antimalware signer.
pub const PS_PROTECTED_SIGNER_ANTIMALWARE: u8 = 3;

impl PS_PROTECTION {
    /// The protection type (`PS_PROTECTED_TYPE_*`).
    pub const fn kind(self) -> u8 {
        self.0 & 0x7
    }

    /// The signer (`PS_PROTECTED_SIGNER_*`).
    pub const fn signer(self) -> u8 {
        self.0 >> 4
    }
}

/// `EPROCESS.ImageFileName` length in bytes (15 bytes, zero padded).
pub const IMAGE_FILE_NAME_LEN: usize = 15;

/// Typed offset tokens for the `EPROCESS` / `KPROCESS` prefix fields NK
/// maintains. Every token's offset and byte size is checked against Windows 10
/// 19041/19045 public PDB symbols (`lib/ntabi/pdb.rs`).
pub mod field {
    use super::{EPROCESS, IMAGE_FILE_NAME_LEN, PS_PROTECTION};
    use crate::field::Field;
    use crate::ke::LIST_ENTRY;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicI64, AtomicPtr, AtomicU8, AtomicU32, AtomicU64};

    /// `KPROCESS.DirectoryTableBase`: physical address of the process's top-level
    /// page table (CR3 on x86-64, TTBR0 on arm64).
    pub const DIRECTORY_TABLE_BASE: Field<EPROCESS, u64> = Field::at(0x28);
    /// `KPROCESS.BasePriority`: one signed byte, the priority a thread of
    /// the process has unless it is set apart. The System process's is 8.
    pub const BASE_PRIORITY: Field<EPROCESS, AtomicU8> = Field::at(0x280);
    /// `UniqueProcessId`: the process id, pointer-sized.
    pub const UNIQUE_PROCESS_ID: Field<EPROCESS, u64> = Field::at(0x440);
    /// `ActiveProcessLinks`: doubly-linked list of live processes.
    pub const ACTIVE_PROCESS_LINKS: Field<EPROCESS, LIST_ENTRY> = Field::at(0x448);
    /// `Flags2`, whose bits 12 to 14 are `DefaultPagePriority`.
    pub const FLAGS2: Field<EPROCESS, AtomicU32> = Field::at(0x460);
    /// `Flags`, whose bits 27 to 29 are `DefaultIoPriority` and bit 20 is `Background`.
    pub const FLAGS: Field<EPROCESS, AtomicU32> = Field::at(0x464);
    /// `CreateTime`: when the process was made, as system time.
    pub const CREATE_TIME: Field<EPROCESS, i64> = Field::at(0x468);
    /// `Token`: the process's primary token, as an `EX_FAST_REF`.
    pub const TOKEN: Field<EPROCESS, AtomicPtr<c_void>> = Field::at(0x4B8);
    /// `Win32Process`: pointer to `win32k` per-process state (`W32PROCESS`).
    pub const WIN32_PROCESS: Field<EPROCESS, AtomicPtr<c_void>> = Field::at(0x508);
    /// `Job`: the job the process is in, or null.
    pub const JOB: Field<EPROCESS, AtomicPtr<c_void>> = Field::at(0x510);
    /// `SectionObject`: pointer to the process's primary image section object.
    pub const SECTION_OBJECT: Field<EPROCESS, AtomicPtr<c_void>> = Field::at(0x518);
    /// `SectionBaseAddress`: user-mode base address of the primary image.
    pub const SECTION_BASE_ADDRESS: Field<EPROCESS, AtomicU64> = Field::at(0x520);
    /// `Win32WindowStation`: handle to the process's window station.
    pub const WIN32_WINDOW_STATION: Field<EPROCESS, AtomicPtr<c_void>> = Field::at(0x538);
    /// `InheritedFromUniqueProcessId`: parent process id, pointer-sized.
    pub const INHERITED_FROM_UNIQUE_PROCESS_ID: Field<EPROCESS, u64> = Field::at(0x540);
    /// `Peb`: user-mode `PEB` pointer (null for the System process).
    pub const PEB: Field<EPROCESS, AtomicU64> = Field::at(0x550);
    /// `Session`: the session the process is in (`MM_SESSION_SPACE`), or null.
    pub const SESSION: Field<EPROCESS, AtomicPtr<c_void>> = Field::at(0x558);
    /// `QuotaBlock`: process quota block pointer (left null for System).
    pub const QUOTA_BLOCK: Field<EPROCESS, *mut c_void> = Field::at(0x568);
    /// `ObjectTable`: pointer to the process's handle table (`HANDLE_TABLE`).
    pub const OBJECT_TABLE: Field<EPROCESS, *mut c_void> = Field::at(0x570);
    /// `ImageFileName`: the image's name, 15 bytes, zero padded.
    pub const IMAGE_FILE_NAME: Field<EPROCESS, [u8; IMAGE_FILE_NAME_LEN]> = Field::at(0x5A8);
    /// `ActiveThreads`: number of non-terminated threads in the process.
    pub const ACTIVE_THREADS: Field<EPROCESS, AtomicU32> = Field::at(0x5F0);
    /// `ExitStatus`: process exit status (`STATUS_PENDING` while alive).
    pub const EXIT_STATUS: Field<EPROCESS, AtomicU32> = Field::at(0x7D4);
    /// `VadRoot`: root of the process's VAD tree.
    pub const VAD_ROOT: Field<EPROCESS, u64> = Field::at(0x7D8);
    /// `ExitTime`: when the process exited, as system time (0 while alive).
    pub const EXIT_TIME: Field<EPROCESS, AtomicI64> = Field::at(0x840);
    /// `ServerSilo`: the server silo the process is in, or null.
    pub const SERVER_SILO: Field<EPROCESS, AtomicPtr<c_void>> = Field::at(0x870);
    /// `Protection`: the process's `PS_PROTECTION`, fixed at creation.
    pub const PROTECTION: Field<EPROCESS, PS_PROTECTION> = Field::at(0x87A);
    /// `DiskCounters`: `PROCESS_DISK_COUNTERS` pointer, or null.
    pub const DISK_COUNTERS: Field<EPROCESS, *mut c_void> = Field::at(0x8B8);
    /// `DxgProcess`: pointer to `dxgkrnl` per-process state (`DXGPROCESS`).
    pub const DXG_PROCESS: Field<EPROCESS, AtomicPtr<c_void>> = Field::at(0x960);
    /// `Win32KFilterSet`: Win32k system-call filter set index.
    pub const WIN32K_FILTER_SET: Field<EPROCESS, AtomicU32> = Field::at(0x968);
}

/// `KPROCESS.DirectoryTableBase` byte offset.
pub const DIRECTORY_TABLE_BASE: usize = field::DIRECTORY_TABLE_BASE.offset();
/// `KPROCESS.BasePriority` byte offset.
pub const BASE_PRIORITY: usize = field::BASE_PRIORITY.offset();
/// `UniqueProcessId` byte offset.
pub const UNIQUE_PROCESS_ID: usize = field::UNIQUE_PROCESS_ID.offset();
/// `ActiveProcessLinks` byte offset.
pub const ACTIVE_PROCESS_LINKS: usize = field::ACTIVE_PROCESS_LINKS.offset();
/// `CreateTime` byte offset.
pub const CREATE_TIME: usize = field::CREATE_TIME.offset();
/// `Token` byte offset.
pub const TOKEN: usize = field::TOKEN.offset();
/// `SectionObject` byte offset.
pub const SECTION_OBJECT: usize = field::SECTION_OBJECT.offset();
/// `SectionBaseAddress` byte offset.
pub const SECTION_BASE_ADDRESS: usize = field::SECTION_BASE_ADDRESS.offset();
/// `InheritedFromUniqueProcessId` byte offset.
pub const INHERITED_FROM_UNIQUE_PROCESS_ID: usize =
    field::INHERITED_FROM_UNIQUE_PROCESS_ID.offset();
/// `Peb` byte offset.
pub const PEB: usize = field::PEB.offset();
/// `ObjectTable` byte offset.
pub const OBJECT_TABLE: usize = field::OBJECT_TABLE.offset();
/// `ActiveThreads` byte offset.
pub const ACTIVE_THREADS: usize = field::ACTIVE_THREADS.offset();
/// `ExitTime` byte offset.
pub const EXIT_TIME: usize = field::EXIT_TIME.offset();
/// `ExitStatus` byte offset.
pub const EXIT_STATUS: usize = field::EXIT_STATUS.offset();
/// `VadRoot` byte offset.
pub const VAD_ROOT: usize = field::VAD_ROOT.offset();
/// `DiskCounters` byte offset.
pub const DISK_COUNTERS: usize = field::DISK_COUNTERS.offset();
/// `Flags2` byte offset.
pub const FLAGS2: usize = field::FLAGS2.offset();
pub const DEFAULT_PAGE_PRIORITY_SHIFT: u32 = 12;
/// `Flags` byte offset.
pub const FLAGS: usize = field::FLAGS.offset();
pub const DEFAULT_IO_PRIORITY_SHIFT: u32 = 27;
/// `Flags.Background`: the process runs in background mode.
pub const BACKGROUND: u32 = 1 << 20;
/// The bits of an `EX_FAST_REF` that are a count, not part of the
/// pointer. Objects are 16-byte aligned, so a pointer has them clear.
pub const FAST_REF_COUNT_MASK: usize = 0xF;
/// `Win32Process` byte offset.
pub const WIN32_PROCESS: usize = field::WIN32_PROCESS.offset();
/// `Job` byte offset.
pub const JOB: usize = field::JOB.offset();
/// `Win32WindowStation` byte offset.
pub const WIN32_WINDOW_STATION: usize = field::WIN32_WINDOW_STATION.offset();
/// `ServerSilo` byte offset.
pub const SERVER_SILO: usize = field::SERVER_SILO.offset();
/// `DxgProcess` byte offset.
pub const DXG_PROCESS: usize = field::DXG_PROCESS.offset();
/// `Win32KFilterSet` byte offset.
pub const WIN32K_FILTER_SET: usize = field::WIN32K_FILTER_SET.offset();
/// `Session` byte offset.
pub const SESSION: usize = field::SESSION.offset();
/// `QuotaBlock` byte offset.
pub const QUOTA_BLOCK: usize = field::QUOTA_BLOCK.offset();
/// `ImageFileName` byte offset.
pub const IMAGE_FILE_NAME: usize = field::IMAGE_FILE_NAME.offset();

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ps_protection_extracts_kind_and_signer() {
        assert_eq!(PS_PROTECTION::default().kind(), PS_PROTECTED_TYPE_NONE);
        assert_eq!(PS_PROTECTION::default().signer(), 0);
        // Signer in high nibble, type in bits 0..3, audit bit in bit 3.
        let ppl_am =
            PS_PROTECTION((PS_PROTECTED_SIGNER_ANTIMALWARE << 4) | 0x08 | PS_PROTECTED_TYPE_LIGHT);
        assert_eq!(ppl_am.kind(), PS_PROTECTED_TYPE_LIGHT);
        assert_eq!(ppl_am.signer(), PS_PROTECTED_SIGNER_ANTIMALWARE);
        let full = PS_PROTECTION((0x06 << 4) | PS_PROTECTED_TYPE_PROTECTED);
        assert_eq!(full.kind(), PS_PROTECTED_TYPE_PROTECTED);
        assert_eq!(full.signer(), 0x06);
    }
}
