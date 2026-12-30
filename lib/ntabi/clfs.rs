//! Common Log File System (CLFS) public kernel ABI definitions (`wdm.h` /
//! `clfs.h`).
//!
//! Structure layouts and constants follow Microsoft's public WDK documentation
//! for `clfs.sys` (NT 10.0.19041 line, x86-64 and aarch64).

#![allow(non_upper_case_globals)]

use crate::etw::GUID;
use core::ffi::c_void;
use core::mem::{align_of, offset_of, size_of};

/// [`CLFS_LSN`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_cls_lsn):
/// opaque 64-bit Log Sequence Number identifying a record within a CLFS stream.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct CLFS_LSN {
    pub Internal: u64,
}

impl CLFS_LSN {
    /// Null LSN (`CLFS_LSN_NULL`, value `0`).
    pub const NULL: Self = Self { Internal: 0 };
    /// Invalid / sentinel LSN (`CLFS_LSN_INVALID`, value `u64::MAX`).
    pub const INVALID: Self = Self { Internal: u64::MAX };

    /// Return `true` when this LSN is neither `CLFS_LSN_NULL`, `CLFS_LSN_INVALID`,
    /// nor `CLFS_LSN_INVALID_CONTAINER`.
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.Internal != 0
            && self.Internal != u64::MAX
            && self.Internal != CLFS_LSN_INVALID_CONTAINER
    }
}

/// Raw `u64` value for `CLFS_LSN_NULL`.
pub const CLFS_LSN_NULL: u64 = 0;
/// Raw `u64` value for `CLFS_LSN_INVALID`.
pub const CLFS_LSN_INVALID: u64 = u64::MAX;
/// Sentinel LSN returned by `clfs.sys` for an unset/invalid container (`0xFFFF_FFFF_0000_0000`).
pub const CLFS_LSN_INVALID_CONTAINER: u64 = 0xFFFF_FFFF_0000_0000;

/// [`CLFS_WRITE_ENTRY`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_cls_write_entry):
/// scatter-gather buffer entry passed to `ClfsReserveAndAppendLog`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CLFS_WRITE_ENTRY {
    pub Buffer: *mut c_void,
    pub ByteLength: u32,
    pub _pad: u32,
}

/// `CLFS_RECORD_TYPE` (`UCHAR` / `u8`): log record kind tag.
pub type CLFS_RECORD_TYPE = u8;

/// Client data record (`ClfsDataRecord`).
pub const CLFS_RECORD_DATA: CLFS_RECORD_TYPE = 0x01;
/// Client restart record (`ClfsRestartRecord`).
pub const CLFS_RECORD_RESTART: CLFS_RECORD_TYPE = 0x02;
/// Mask matching either data or restart client records (`ClfsClientRecord`).
pub const CLFS_RECORD_CLIENT: CLFS_RECORD_TYPE = 0x03;

/// [`CLFS_CONTEXT_MODE`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ne-wdm-_cls_context_mode):
/// traversal mode for `ClfsReadLogRecord` / `ClfsReadNextLogRecord`.
pub type CLFS_CONTEXT_MODE = u32;

pub const ClfsContextNone: CLFS_CONTEXT_MODE = 0;
pub const ClfsContextUndoNext: CLFS_CONTEXT_MODE = 1;
pub const ClfsContextPrevious: CLFS_CONTEXT_MODE = 2;
pub const ClfsContextForward: CLFS_CONTEXT_MODE = 3;

/// `CLFS_SCAN_MODE` (`UCHAR` / `u8`): container enumeration flags for `ClfsScanLogContainers`.
pub type CLFS_SCAN_MODE = u8;

pub const CLFS_SCAN_INIT: CLFS_SCAN_MODE = 0x01;
pub const CLFS_SCAN_FORWARD: CLFS_SCAN_MODE = 0x02;
pub const CLFS_SCAN_BACKWARD: CLFS_SCAN_MODE = 0x04;
pub const CLFS_SCAN_CLOSE: CLFS_SCAN_MODE = 0x08;
pub const CLFS_SCAN_INITIALIZED: CLFS_SCAN_MODE = 0x10;
pub const CLFS_SCAN_BUFFERED: CLFS_SCAN_MODE = 0x20;

/// [`CLFS_LOG_INFORMATION_CLASS`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ne-wdm-_cls_log_information_class):
/// metadata class selector for `ClfsQueryLogFileInformation`.
pub type CLFS_LOG_INFORMATION_CLASS = u32;

pub const ClfsLogBasicInformation: CLFS_LOG_INFORMATION_CLASS = 0;
pub const ClfsLogBasicInformationPhysical: CLFS_LOG_INFORMATION_CLASS = 1;
pub const ClfsLogPhysicalNameInformation: CLFS_LOG_INFORMATION_CLASS = 2;
pub const ClfsLogStreamIdentifierInformation: CLFS_LOG_INFORMATION_CLASS = 3;
pub const ClfsLogSystemMarkingInformation: CLFS_LOG_INFORMATION_CLASS = 4;
pub const ClfsLogPhysicalLsnInformation: CLFS_LOG_INFORMATION_CLASS = 5;

/// [`CLFS_INFORMATION`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_cls_information)
/// (`_CLS_INFORMATION`): metadata and LSN boundaries for a CLFS stream or
/// physical log, returned by `ClfsGetLogFileInformation` /
/// `ClfsQueryLogFileInformation(ClfsLogBasicInformation)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CLFS_INFORMATION {
    pub TotalAvailable: i64,
    pub CurrentAvailable: i64,
    pub TotalReservation: i64,
    pub BaseFileSize: u64,
    pub ContainerSize: u64,
    pub TotalContainers: u32,
    pub FreeContainers: u32,
    pub TotalClients: u32,
    pub Attributes: u32,
    pub FlushThreshold: u32,
    pub SectorSize: u32,
    pub MinArchiveTailLsn: CLFS_LSN,
    pub BaseLsn: CLFS_LSN,
    pub LastFlushedLsn: CLFS_LSN,
    pub LastLsn: CLFS_LSN,
    pub RestartLsn: CLFS_LSN,
    pub Identity: GUID,
}

impl Default for CLFS_INFORMATION {
    fn default() -> Self {
        Self {
            TotalAvailable: 0,
            CurrentAvailable: 0,
            TotalReservation: 0,
            BaseFileSize: 0,
            ContainerSize: 0,
            TotalContainers: 0,
            FreeContainers: 0,
            TotalClients: 0,
            Attributes: 0,
            FlushThreshold: 0,
            SectorSize: 0,
            MinArchiveTailLsn: CLFS_LSN::NULL,
            BaseLsn: CLFS_LSN::NULL,
            LastFlushedLsn: CLFS_LSN::NULL,
            LastLsn: CLFS_LSN::NULL,
            RestartLsn: CLFS_LSN::NULL,
            Identity: GUID {
                Data1: 0,
                Data2: 0,
                Data3: 0,
                Data4: [0; 8],
            },
        }
    }
}

/// Append/open option flags (`CLFS_FLAG_*`, `wdm.h` / `clfs.h`).
pub const CLFS_FLAG_NO_FLAGS: u32 = 0x00;
pub const CLFS_FLAG_FORCE_APPEND: u32 = 0x01;
pub const CLFS_FLAG_FORCE_FLUSH: u32 = 0x02;
pub const CLFS_FLAG_USE_RESERVATION: u32 = 0x04;
pub const CLFS_FLAG_FILTER_INTERMEDIATE_LEVEL: u32 = 0x10;
pub const CLFS_FLAG_FILTER_TOP_LEVEL: u32 = 0x20;

/// NT create-disposition values accepted by kernel-mode `ClfsCreateLogFile`
/// (`wdm.h`: `FILE_SUPERSEDE`..`FILE_OVERWRITE_IF`, NOT Win32 `CREATE_*`/`OPEN_*`).
pub const CLFS_FILE_SUPERSEDE: u32 = 0;
pub const CLFS_FILE_OPEN: u32 = 1;
pub const CLFS_FILE_CREATE: u32 = 2;
pub const CLFS_FILE_OPEN_IF: u32 = 3;
pub const CLFS_FILE_OVERWRITE: u32 = 4;
pub const CLFS_FILE_OVERWRITE_IF: u32 = 5;

/// Canonical CLFS log name prefix (`LOG:`).
pub const CLFS_LOG_NAME_PREFIX: &str = "LOG:";

/// Multiplexed CLFS client stream identifier (`CLFS_CLIENT_ID`).
pub type CLFS_CLIENT_ID = u8;

const _: () = {
    assert!(size_of::<CLFS_LSN>() == 8);
    assert!(align_of::<CLFS_LSN>() == 8);

    assert!(size_of::<CLFS_WRITE_ENTRY>() == 16);
    assert!(align_of::<CLFS_WRITE_ENTRY>() == 8);
    assert!(offset_of!(CLFS_WRITE_ENTRY, Buffer) == 0);
    assert!(offset_of!(CLFS_WRITE_ENTRY, ByteLength) == 8);

    assert!(size_of::<CLFS_INFORMATION>() == 0x78);
    assert!(align_of::<CLFS_INFORMATION>() == 8);
    assert!(offset_of!(CLFS_INFORMATION, TotalAvailable) == 0x00);
    assert!(offset_of!(CLFS_INFORMATION, CurrentAvailable) == 0x08);
    assert!(offset_of!(CLFS_INFORMATION, TotalReservation) == 0x10);
    assert!(offset_of!(CLFS_INFORMATION, BaseFileSize) == 0x18);
    assert!(offset_of!(CLFS_INFORMATION, ContainerSize) == 0x20);
    assert!(offset_of!(CLFS_INFORMATION, TotalContainers) == 0x28);
    assert!(offset_of!(CLFS_INFORMATION, FreeContainers) == 0x2C);
    assert!(offset_of!(CLFS_INFORMATION, TotalClients) == 0x30);
    assert!(offset_of!(CLFS_INFORMATION, Attributes) == 0x34);
    assert!(offset_of!(CLFS_INFORMATION, FlushThreshold) == 0x38);
    assert!(offset_of!(CLFS_INFORMATION, SectorSize) == 0x3C);
    assert!(offset_of!(CLFS_INFORMATION, MinArchiveTailLsn) == 0x40);
    assert!(offset_of!(CLFS_INFORMATION, BaseLsn) == 0x48);
    assert!(offset_of!(CLFS_INFORMATION, LastFlushedLsn) == 0x50);
    assert!(offset_of!(CLFS_INFORMATION, LastLsn) == 0x58);
    assert!(offset_of!(CLFS_INFORMATION, RestartLsn) == 0x60);
    assert!(offset_of!(CLFS_INFORMATION, Identity) == 0x68);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clfs_lsn_sentinels_and_ordering() {
        assert!(!CLFS_LSN::NULL.is_valid());
        assert!(!CLFS_LSN::INVALID.is_valid());
        assert!(
            !(CLFS_LSN {
                Internal: CLFS_LSN_INVALID_CONTAINER
            })
            .is_valid()
        );
        assert_eq!(CLFS_LSN::NULL.Internal, CLFS_LSN_NULL);
        assert_eq!(CLFS_LSN::INVALID.Internal, CLFS_LSN_INVALID);
        let a = CLFS_LSN { Internal: 0x100 };
        let b = CLFS_LSN { Internal: 0x200 };
        assert!(a.is_valid());
        assert!(a < b);
    }

    #[test]
    fn clfs_struct_layouts_match_wdk() {
        assert_eq!(size_of::<CLFS_LSN>(), 8);
        assert_eq!(size_of::<CLFS_WRITE_ENTRY>(), 16);
        assert_eq!(size_of::<CLFS_INFORMATION>(), 120);
        assert_eq!(offset_of!(CLFS_INFORMATION, TotalContainers), 40);
        assert_eq!(offset_of!(CLFS_INFORMATION, BaseLsn), 72);
        assert_eq!(offset_of!(CLFS_INFORMATION, LastLsn), 88);
        assert_eq!(offset_of!(CLFS_INFORMATION, Identity), 104);

        let info = CLFS_INFORMATION::default();
        assert_eq!(info.TotalAvailable, 0);
        assert_eq!(info.CurrentAvailable, 0);
        assert_eq!(info.TotalReservation, 0);
        assert_eq!(info.BaseFileSize, 0);
        assert_eq!(info.ContainerSize, 0);
        assert_eq!(info.TotalContainers, 0);
        assert_eq!(info.FreeContainers, 0);
        assert_eq!(info.TotalClients, 0);
        assert_eq!(info.Attributes, 0);
        assert_eq!(info.FlushThreshold, 0);
        assert_eq!(info.SectorSize, 0);
        assert_eq!(info.MinArchiveTailLsn, CLFS_LSN::NULL);
        assert_eq!(info.BaseLsn, CLFS_LSN::NULL);
        assert_eq!(info.LastFlushedLsn, CLFS_LSN::NULL);
        assert_eq!(info.LastLsn, CLFS_LSN::NULL);
        assert_eq!(info.RestartLsn, CLFS_LSN::NULL);
        assert_eq!(info.Identity.Data1, 0);
        assert_eq!(info.Identity.Data4, [0; 8]);
    }

    #[test]
    fn clfs_constants_match_wdk() {
        assert_eq!(CLFS_RECORD_DATA, 0x01);
        assert_eq!(CLFS_RECORD_RESTART, 0x02);
        assert_eq!(CLFS_RECORD_CLIENT, 0x03);
        assert_eq!(ClfsContextNone, 0);
        assert_eq!(ClfsContextUndoNext, 1);
        assert_eq!(ClfsContextPrevious, 2);
        assert_eq!(ClfsContextForward, 3);
        assert_eq!(CLFS_SCAN_INIT, 0x01);
        assert_eq!(CLFS_SCAN_FORWARD, 0x02);
        assert_eq!(CLFS_SCAN_CLOSE, 0x08);
        assert_eq!(CLFS_FLAG_NO_FLAGS, 0x00);
        assert_eq!(CLFS_FLAG_FORCE_APPEND, 0x01);
        assert_eq!(CLFS_FLAG_FORCE_FLUSH, 0x02);
        assert_eq!(CLFS_FLAG_USE_RESERVATION, 0x04);
        assert_eq!(CLFS_FLAG_FILTER_INTERMEDIATE_LEVEL, 0x10);
        assert_eq!(CLFS_FLAG_FILTER_TOP_LEVEL, 0x20);
        assert_eq!(CLFS_FILE_SUPERSEDE, 0);
        assert_eq!(CLFS_FILE_OPEN, 1);
        assert_eq!(CLFS_FILE_CREATE, 2);
        assert_eq!(CLFS_FILE_OPEN_IF, 3);
        assert_eq!(CLFS_FILE_OVERWRITE, 4);
        assert_eq!(CLFS_FILE_OVERWRITE_IF, 5);
        assert_eq!(CLFS_LOG_NAME_PREFIX, "LOG:");
    }
}
