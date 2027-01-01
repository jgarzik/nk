//! `NTSTATUS` values NK returns or checks.
//!
//! Values are from Microsoft's public `ntstatus.h`.

pub type NTSTATUS = i32;

const fn err(v: u32) -> NTSTATUS {
    v as i32
}

pub const STATUS_SUCCESS: NTSTATUS = 0;
pub const STATUS_ABANDONED_WAIT_0: NTSTATUS = 0x80;
pub const STATUS_ALERTED: NTSTATUS = 0x101;
pub const STATUS_TIMEOUT: NTSTATUS = 0x102;
pub const STATUS_IO_TIMEOUT: NTSTATUS = 0xC000_00B5u32 as i32;
pub const STATUS_INVALID_DEVICE_OBJECT_PARAMETER: NTSTATUS = 0xC000_0369u32 as i32;
/// A mirrored volume served the read from its other copy.
pub const STATUS_FT_READ_FROM_COPY: NTSTATUS = 0x4000_0035;
/// The medium may have been changed: the volume must be verified.
pub const STATUS_VERIFY_REQUIRED: NTSTATUS = 0x8000_0016u32 as NTSTATUS;
pub const STATUS_CANCELLED: NTSTATUS = 0xC000_0120u32 as NTSTATUS;
pub const STATUS_PENDING: NTSTATUS = 0x103;
pub const STATUS_REPARSE: NTSTATUS = 0x104;
pub const STATUS_MORE_ENTRIES: NTSTATUS = 0x105;
pub const STATUS_NOT_ALL_ASSIGNED: NTSTATUS = 0x106;
pub const STATUS_SOME_NOT_MAPPED: NTSTATUS = 0x107;
pub const STATUS_NOTIFY_CLEANUP: NTSTATUS = 0x10B;
pub const STATUS_NOTIFY_ENUM_DIR: NTSTATUS = 0x10C;
pub const STATUS_OBJECT_NAME_EXISTS: NTSTATUS = 0x4000_0000;
pub const STATUS_WAS_LOCKED: NTSTATUS = 0x4000_0019;
pub const STATUS_NO_MATCH: NTSTATUS = err(0xC000_0272);
pub const STATUS_DATATYPE_MISALIGNMENT: NTSTATUS = err(0x8000_0002);
pub const STATUS_BUFFER_OVERFLOW: NTSTATUS = err(0x8000_0005);
pub const STATUS_NO_MORE_ENTRIES: NTSTATUS = err(0x8000_001A);
pub const STATUS_MUTANT_NOT_OWNED: NTSTATUS = err(0xC000_0046);
pub const STATUS_SEMAPHORE_LIMIT_EXCEEDED: NTSTATUS = err(0xC000_0047);
pub const STATUS_UNSUCCESSFUL: NTSTATUS = err(0xC000_0001);
pub const STATUS_NOT_IMPLEMENTED: NTSTATUS = err(0xC000_0002);
pub const STATUS_INVALID_INFO_CLASS: NTSTATUS = err(0xC000_0003);
pub const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = err(0xC000_0004);
pub const STATUS_ACCESS_VIOLATION: NTSTATUS = err(0xC000_0005);
/// A page could not be read in: what a fault on it raises.
pub const STATUS_IN_PAGE_ERROR: NTSTATUS = err(0xC000_0006);
pub const STATUS_INVALID_HANDLE: NTSTATUS = err(0xC000_0008);
pub const STATUS_INVALID_PARAMETER: NTSTATUS = err(0xC000_000D);
pub const STATUS_NO_SUCH_DEVICE: NTSTATUS = err(0xC000_000E);
pub const STATUS_INVALID_DEVICE_REQUEST: NTSTATUS = err(0xC000_0010);
pub const STATUS_END_OF_FILE: NTSTATUS = err(0xC000_0011);
/// A disk was asked for a sector it does not have.
pub const STATUS_NONEXISTENT_SECTOR: NTSTATUS = err(0xC000_0015);
pub const STATUS_NO_MEMORY: NTSTATUS = err(0xC000_0017);
pub const STATUS_NOT_MAPPED_VIEW: NTSTATUS = err(0xC000_0019);
pub const STATUS_INVALID_SYSTEM_SERVICE: NTSTATUS = err(0xC000_001C);
pub const STATUS_INVALID_PAGE_PROTECTION: NTSTATUS = err(0xC000_0045);
pub const STATUS_MORE_PROCESSING_REQUIRED: NTSTATUS = err(0xC000_0016);
pub const STATUS_BUFFER_TOO_SMALL: NTSTATUS = err(0xC000_0023);
pub const STATUS_ACCESS_DENIED: NTSTATUS = err(0xC000_0022);
pub const STATUS_OBJECT_TYPE_MISMATCH: NTSTATUS = err(0xC000_0024);
pub const STATUS_INVALID_PARAMETER_MIX: NTSTATUS = err(0xC000_0030);
pub const STATUS_OBJECT_NAME_INVALID: NTSTATUS = err(0xC000_0033);
pub const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = err(0xC000_0034);
pub const STATUS_OBJECT_NAME_COLLISION: NTSTATUS = err(0xC000_0035);
pub const STATUS_DUPLICATE_NAME: NTSTATUS = err(0xC000_00BD);
pub const STATUS_DUPLICATE_OBJECTID: NTSTATUS = err(0xC000_022A);
pub const STATUS_OBJECT_PATH_NOT_FOUND: NTSTATUS = err(0xC000_003A);
pub const STATUS_OBJECT_PATH_SYNTAX_BAD: NTSTATUS = err(0xC000_003B);
pub const STATUS_UNKNOWN_REVISION: NTSTATUS = err(0xC000_0058);
pub const STATUS_INVALID_OWNER: NTSTATUS = err(0xC000_005A);
pub const STATUS_INVALID_PRIMARY_GROUP: NTSTATUS = err(0xC000_005B);
pub const STATUS_NO_TOKEN: NTSTATUS = err(0xC000_007C);
pub const STATUS_NO_SUCH_LOGON_SESSION: NTSTATUS = err(0xC000_005F);
pub const STATUS_NO_IMPERSONATION_TOKEN: NTSTATUS = err(0xC000_005C);
pub const STATUS_BAD_IMPERSONATION_LEVEL: NTSTATUS = err(0xC000_00A5);
pub const STATUS_CANT_OPEN_ANONYMOUS: NTSTATUS = err(0xC000_00A6);
pub const STATUS_BAD_TOKEN_TYPE: NTSTATUS = err(0xC000_00A8);
pub const STATUS_NO_SECURITY_ON_OBJECT: NTSTATUS = err(0xC000_00D7);
pub const STATUS_REVISION_MISMATCH: NTSTATUS = err(0xC000_0059);
pub const STATUS_INVALID_ACL: NTSTATUS = err(0xC000_0077);
pub const STATUS_INVALID_SID: NTSTATUS = err(0xC000_0078);
pub const STATUS_INVALID_SECURITY_DESCR: NTSTATUS = err(0xC000_0079);
pub const STATUS_ALLOTTED_SPACE_EXCEEDED: NTSTATUS = err(0xC000_0099);
pub const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = err(0xC000_009A);
pub const STATUS_RANGE_NOT_LOCKED: NTSTATUS = err(0xC000_007E);
pub const STATUS_UNMAPPABLE_CHARACTER: NTSTATUS = err(0xC000_0162);
pub const STATUS_FILE_SYSTEM_LIMITATION: NTSTATUS = err(0xC000_0427);
pub const STATUS_DEVICE_DATA_ERROR: NTSTATUS = err(0xC000_009C);
pub const STATUS_DEVICE_NOT_CONNECTED: NTSTATUS = err(0xC000_009D);
pub const STATUS_DEVICE_POWER_FAILURE: NTSTATUS = err(0xC000_009E);
pub const STATUS_MEDIA_WRITE_PROTECTED: NTSTATUS = err(0xC000_00A2);
pub const STATUS_FILE_LOCK_CONFLICT: NTSTATUS = err(0xC000_0054);
pub const STATUS_IO_DEVICE_ERROR: NTSTATUS = err(0xC000_0185);
pub const STATUS_REGISTRY_CORRUPT: NTSTATUS = err(0xC000_014C);
pub const STATUS_REGISTRY_IO_FAILED: NTSTATUS = err(0xC000_014D);
pub const STATUS_PORT_MESSAGE_TOO_LONG: NTSTATUS = err(0xC000_002F);
pub const STATUS_PORT_DISCONNECTED: NTSTATUS = err(0xC000_0037);
pub const STATUS_PORT_ALREADY_SET: NTSTATUS = err(0xC000_0048);
pub const STATUS_PORT_CONNECTION_REFUSED: NTSTATUS = err(0xC000_0041);
pub const STATUS_INVALID_PORT_HANDLE: NTSTATUS = err(0xC000_0042);
pub const STATUS_REPLY_MESSAGE_MISMATCH: NTSTATUS = err(0xC000_021F);
pub const STATUS_LPC_REPLY_LOST: NTSTATUS = err(0xC000_0253);
pub const STATUS_PORT_CLOSED: NTSTATUS = err(0xC000_0700);
pub const STATUS_MESSAGE_LOST: NTSTATUS = err(0xC000_0701);
pub const STATUS_INVALID_MESSAGE: NTSTATUS = err(0xC000_0702);
pub const STATUS_REQUEST_CANCELED: NTSTATUS = err(0xC000_0703);
pub const STATUS_LPC_REQUESTS_NOT_ALLOWED: NTSTATUS = err(0xC000_0707);
/// Informational status returned by `NtAlpcCancelMessage` when the receiver
/// has already retrieved the message (`0x4000_002E`).
pub const STATUS_MESSAGE_RETRIEVED: NTSTATUS = 0x4000_002E;
pub const STATUS_DEVICE_DOES_NOT_EXIST: NTSTATUS = err(0xC000_00C0);
pub const STATUS_BAD_DESCRIPTOR_FORMAT: NTSTATUS = err(0xC000_00E7);
pub const STATUS_NOT_APPCONTAINER: NTSTATUS = err(0xC000_A200);
pub const STATUS_DIRECTORY_NOT_EMPTY: NTSTATUS = err(0xC000_0101);
pub const STATUS_NAME_TOO_LONG: NTSTATUS = err(0xC000_0106);
pub const STATUS_FILE_CORRUPT_ERROR: NTSTATUS = err(0xC000_0102);
pub const STATUS_CANNOT_DELETE: NTSTATUS = err(0xC000_0121);
pub const STATUS_KEY_DELETED: NTSTATUS = err(0xC000_017C);
pub const STATUS_PRIVILEGE_NOT_HELD: NTSTATUS = err(0xC000_0061);
pub const STATUS_EAS_NOT_SUPPORTED: NTSTATUS = err(0xC000_004F);
pub const STATUS_EA_TOO_LARGE: NTSTATUS = err(0xC000_0050);
pub const STATUS_EA_LIST_INCONSISTENT: NTSTATUS = err(0x8000_0014);
pub const STATUS_NOT_SUPPORTED: NTSTATUS = err(0xC000_00BB);
pub const STATUS_DEVICE_NOT_READY: NTSTATUS = err(0xC000_00A3);
pub const STATUS_INVALID_PARAMETER_2: NTSTATUS = err(0xC000_00F0);
/// A bus driver answered `IRP_MN_QUERY_ID` with an identifier that is
/// not one.
pub const STATUS_PNP_INVALID_ID: NTSTATUS = err(0xC004_0038);
pub const STATUS_INVALID_PARAMETER_3: NTSTATUS = err(0xC000_00F1);
pub const STATUS_INVALID_PARAMETER_4: NTSTATUS = err(0xC000_00F2);
pub const STATUS_INVALID_PARAMETER_5: NTSTATUS = err(0xC000_00F3);
pub const STATUS_INVALID_PARAMETER_8: NTSTATUS = err(0xC000_00F6);
pub const STATUS_NOT_FOUND: NTSTATUS = err(0xC000_0225);
pub const STATUS_USER_MAPPED_FILE: NTSTATUS = err(0xC000_0243);
pub const STATUS_RESOURCE_DATA_NOT_FOUND: NTSTATUS = err(0xC000_0089);
pub const STATUS_RESOURCE_TYPE_NOT_FOUND: NTSTATUS = err(0xC000_008A);
pub const STATUS_RESOURCE_NAME_NOT_FOUND: NTSTATUS = err(0xC000_008B);
pub const STATUS_RESOURCE_LANG_NOT_FOUND: NTSTATUS = err(0xC000_0204);
pub const STATUS_MESSAGE_NOT_FOUND: NTSTATUS = err(0xC000_0109);
pub const STATUS_ALREADY_COMMITTED: NTSTATUS = err(0xC000_0021);
pub const STATUS_WMI_GUID_NOT_FOUND: NTSTATUS = err(0xC000_0295);
pub const STATUS_VARIABLE_NOT_FOUND: NTSTATUS = err(0xC000_0100);
pub const STATUS_DEBUGGER_INACTIVE: NTSTATUS = err(0xC000_0354);
pub const STATUS_RANGE_LIST_CONFLICT: NTSTATUS = err(0xC000_0282);
pub const STATUS_RANGE_NOT_FOUND: NTSTATUS = err(0xC000_028C);
pub const STATUS_WMI_INSTANCE_NOT_FOUND: NTSTATUS = err(0xC000_0296);
pub const STATUS_SERVER_SID_MISMATCH: NTSTATUS = err(0xC000_02A0);
pub const STATUS_JOB_NO_CONTAINER: NTSTATUS = err(0xC000_0509);
pub const STATUS_INVALID_LEVEL: NTSTATUS = err(0xC000_0148);
pub const STATUS_INVALID_IMAGE_FORMAT: NTSTATUS = err(0xC000_007B);
pub const STATUS_INVALID_IMAGE_HASH: NTSTATUS = err(0xC000_0428);
pub const STATUS_IMAGE_ALREADY_LOADED: NTSTATUS = err(0xC000_010E);
pub const STATUS_DRIVER_ORDINAL_NOT_FOUND: NTSTATUS = err(0xC000_0262);
pub const STATUS_DRIVER_ENTRYPOINT_NOT_FOUND: NTSTATUS = err(0xC000_0263);
pub const STATUS_PROCEDURE_NOT_FOUND: NTSTATUS = err(0xC000_007A);
pub const STATUS_IMAGE_MACHINE_TYPE_MISMATCH: NTSTATUS = err(0x4000_000E);
pub const STATUS_HANDLE_NOT_CLOSABLE: NTSTATUS = err(0xC000_0235);
pub const STATUS_DRIVER_UNABLE_TO_LOAD: NTSTATUS = err(0xC000_026C);
pub const STATUS_TOO_LATE: NTSTATUS = err(0xC000_0189);
pub const STATUS_UNRECOGNIZED_VOLUME: NTSTATUS = err(0xC000_014F);
pub const STATUS_PRIVILEGED_INSTRUCTION: NTSTATUS = err(0xC000_0096);
pub const STATUS_TOO_MANY_PAGING_FILES: NTSTATUS = err(0xC000_0097);
pub const STATUS_GUARD_PAGE_VIOLATION: NTSTATUS = err(0x8000_0001);
pub const STATUS_PARTIAL_COPY: NTSTATUS = err(0x8000_000D);
pub const STATUS_IMAGE_NOT_AT_BASE: NTSTATUS = 0x4000_0003;
pub const STATUS_CONFLICTING_ADDRESSES: NTSTATUS = err(0xC000_0018);
pub const STATUS_UNABLE_TO_FREE_VM: NTSTATUS = err(0xC000_001A);
pub const STATUS_NOT_LOCKED: NTSTATUS = err(0xC000_002A);
pub const STATUS_NOT_COMMITTED: NTSTATUS = err(0xC000_002D);
pub const STATUS_WORKING_SET_QUOTA: NTSTATUS = err(0xC000_00A1);
pub const STATUS_COMMITMENT_LIMIT: NTSTATUS = err(0xC000_012D);
pub const STATUS_SECTION_PROTECTION: NTSTATUS = err(0xC000_004E);
pub const STATUS_FREE_VM_NOT_AT_BASE: NTSTATUS = err(0xC000_009F);
pub const STATUS_MEMORY_NOT_ALLOCATED: NTSTATUS = err(0xC000_00A0);
pub const STATUS_NOT_SAME_DEVICE: NTSTATUS = err(0xC000_00D4);
pub const STATUS_REPARSE_POINT_NOT_RESOLVED: NTSTATUS = err(0xC000_0280);
pub const STATUS_INVALID_PARAMETER_1: NTSTATUS = err(0xC000_00EF);
pub const STATUS_INVALID_PARAMETER_6: NTSTATUS = err(0xC000_00F4);
pub const STATUS_STACK_OVERFLOW: NTSTATUS = err(0xC000_00FD);
pub const STATUS_INVALID_ADDRESS: NTSTATUS = err(0xC000_0141);
pub const STATUS_INVALID_VIEW_SIZE: NTSTATUS = err(0xC000_001F);
/// A file was asked for, and there is a directory of that name.
pub const STATUS_FILE_IS_A_DIRECTORY: NTSTATUS = err(0xC000_00BA);
pub const STATUS_INVALID_FILE_FOR_SECTION: NTSTATUS = err(0xC000_0020);
pub const STATUS_SECTION_NOT_IMAGE: NTSTATUS = err(0xC000_0049);
pub const STATUS_SECTION_TOO_BIG: NTSTATUS = err(0xC000_0040);
pub const STATUS_SECTION_NOT_EXTENDED: NTSTATUS = err(0xC000_0087);
pub const STATUS_MAPPED_FILE_SIZE_ZERO: NTSTATUS = err(0xC000_011E);
pub const STATUS_MAPPED_ALIGNMENT: NTSTATUS = err(0xC000_0220);
pub const STATUS_WRONG_VOLUME: NTSTATUS = err(0xC000_0012);
pub const STATUS_QUOTA_LIST_INCONSISTENT: NTSTATUS = err(0xC000_0266);
pub const STATUS_TRANSACTION_REQUEST_NOT_VALID: NTSTATUS = err(0xC019_0013);
pub const STATUS_TRANSACTION_NOT_ACTIVE: NTSTATUS = err(0xC019_0003);
pub const STATUS_TRANSACTION_ALREADY_ABORTED: NTSTATUS = err(0xC019_0015);
pub const STATUS_TRANSACTION_ALREADY_COMMITTED: NTSTATUS = err(0xC019_0016);
pub const STATUS_ENLISTMENT_NOT_SUPERIOR: NTSTATUS = err(0xC019_0033);
pub const STATUS_TM_INITIALIZATION_FAILED: NTSTATUS = err(0xC019_0004);
pub const STATUS_TRANSACTIONMANAGER_NOT_ONLINE: NTSTATUS = err(0xC019_0052);
pub const STATUS_LOG_FULL: NTSTATUS = err(0xC01A_001D);
pub const STATUS_LOG_STATE_INVALID: NTSTATUS = err(0xC01A_002B);

/// `NT_SUCCESS`: success and informational codes are non-negative.
pub const fn nt_success(status: NTSTATUS) -> bool {
    status >= 0
}

/// `NT_ERROR`: the request failed outright. A warning (`0x8...`) is not
/// an error: the request did something, and its results stand.
pub const fn nt_error(status: NTSTATUS) -> bool {
    status as u32 >> 30 == 3
}

/// Another open's access or share mode stands in the way.
pub const STATUS_SHARING_VIOLATION: NTSTATUS = 0xC000_0043_u32 as NTSTATUS;
/// Invalid client ID (PID/TID not found or mismatched).
pub const STATUS_INVALID_CID: NTSTATUS = err(0xC000_000B);
/// Attempt to operate on a process that is terminating.
pub const STATUS_QUOTA_NOT_ENABLED: NTSTATUS = err(0xC000_01A9);
pub const STATUS_PROCESS_IS_TERMINATING: NTSTATUS = err(0xC000_010A);
/// Attempt to operate on a thread that is terminating.
pub const STATUS_SUSPEND_COUNT_EXCEEDED: NTSTATUS = err(0xC000_004A);
pub const STATUS_THREAD_IS_TERMINATING: NTSTATUS = err(0xC000_004B);
/// A worker factory or system shutdown is in progress.
pub const STATUS_SHUTDOWN_IN_PROGRESS: NTSTATUS = err(0xC000_02FE);
/// A user-mode APC was delivered while waiting alertably.
pub const STATUS_USER_APC: NTSTATUS = 0x0000_00C0;
/// Process is already converted to a Win32 GUI process (informational success).
pub const STATUS_ALREADY_WIN32: NTSTATUS = 0x4000_001B;
/// `NtCallbackReturn` was called when no kernel-to-user callback is active.
pub const STATUS_NO_CALLBACK_ACTIVE: NTSTATUS = err(0xC000_0258);
/// `NtSetTimerResolution(..., FALSE, ...)` was called when the calling process
/// has no active timer-resolution request (MS-ERREF `0xC0000245`).
pub const STATUS_TIMER_RESOLUTION_NOT_SET: NTSTATUS = err(0xC000_0245);
/// Requested opportunistic lock cannot be granted.
pub const STATUS_OPLOCK_NOT_GRANTED: NTSTATUS = err(0xC000_00E2);
/// Invalid opportunistic lock protocol operation or state transition.
pub const STATUS_INVALID_OPLOCK_PROTOCOL: NTSTATUS = err(0xC000_00E3);
/// An oplock break is in progress (informational success for `COMPLETE_IF_OPLOCKED`).
pub const STATUS_OPLOCK_BREAK_IN_PROGRESS: NTSTATUS = 0x0000_0108;
/// Oplock could not be broken because caller holds conflicting handle/flags.
pub const STATUS_CANNOT_BREAK_OPLOCK: NTSTATUS = err(0xC000_0909);
/// Oplock handle was closed while an oplock was held.
pub const STATUS_OPLOCK_HANDLE_CLOSED: NTSTATUS = 0x0000_0216;
/// The buffer passed to `RtlCompressBuffer` contained only zero bytes.
pub const STATUS_BUFFER_ALL_ZEROS: NTSTATUS = 0x0000_0117;
/// The compressed buffer is malformed or truncated.
pub const STATUS_BAD_COMPRESSION_BUFFER: NTSTATUS = err(0xC000_0242);
/// The requested compression format or engine is not supported.
pub const STATUS_UNSUPPORTED_COMPRESSION: NTSTATUS = err(0xC000_025F);
/// A requested byte-range lock could not be granted immediately.
pub const STATUS_LOCK_NOT_GRANTED: NTSTATUS = err(0xC000_0055);
pub const STATUS_DELETE_PENDING: NTSTATUS = err(0xC000_0056);
/// Reparse point data buffer is malformed.
pub const STATUS_IO_REPARSE_DATA_INVALID: NTSTATUS = err(0xC000_0278);
/// Reparse point tag does not match or is invalid.
pub const STATUS_IO_REPARSE_TAG_INVALID: NTSTATUS = err(0xC000_0276);
/// A user buffer faulted during cached I/O copy.
pub const STATUS_INVALID_USER_BUFFER: NTSTATUS = err(0xC000_00E8);
/// Unexpected I/O error surfaced by the cache manager.
pub const STATUS_UNEXPECTED_IO_ERROR: NTSTATUS = err(0xC000_00E9);
/// Unexpected memory-manager section creation failure in the cache manager.
pub const STATUS_UNEXPECTED_MM_CREATE_ERR: NTSTATUS = err(0xC000_00EA);
/// Unexpected memory-manager view mapping failure in the cache manager.
pub const STATUS_UNEXPECTED_MM_MAP_ERROR: NTSTATUS = err(0xC000_00EB);
/// Unexpected memory-manager section extension failure in the cache manager.
pub const STATUS_UNEXPECTED_MM_EXTEND_ERR: NTSTATUS = err(0xC000_00EC);
/// Cache manager requires a file-system callback to complete the request.
pub const STATUS_CACHE_MANAGER_CALLBACK_NEEDED: NTSTATUS = err(0xC000_A008);
/// Page in cache is locked and cannot be purged (informational success).
pub const STATUS_CACHE_PAGE_LOCKED: NTSTATUS = 0x0000_0115;
/// The requested object, callback, or ETW notification event is already registered.
pub const STATUS_ALREADY_REGISTERED: NTSTATUS = err(0xC000_0718);
/// The registry has reached its maximum configured quota size.
pub const STATUS_REGISTRY_QUOTA_LIMIT: NTSTATUS = err(0xC000_0256);
pub const STATUS_CHILD_MUST_BE_VOLATILE: NTSTATUS = err(0xC000_0181);

/// A non-negative `NTSTATUS` (`NT_SUCCESS(status)` — Success or Informational
/// band, `0x0000_0000..=0x7FFF_FFFF`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct NtSuccess(NTSTATUS);

impl NtSuccess {
    pub const SUCCESS: Self = Self(STATUS_SUCCESS);
    pub const PENDING: Self = Self(STATUS_PENDING);
    pub const ALERTED: Self = Self(STATUS_ALERTED);
    pub const TIMEOUT: Self = Self(STATUS_TIMEOUT);
    pub const USER_APC: Self = Self(STATUS_USER_APC);
    pub const ABANDONED_WAIT_0: Self = Self(STATUS_ABANDONED_WAIT_0);
    pub const MORE_ENTRIES: Self = Self(STATUS_MORE_ENTRIES);
    pub const NOT_ALL_ASSIGNED: Self = Self(STATUS_NOT_ALL_ASSIGNED);
    pub const NOTIFY_CLEANUP: Self = Self(STATUS_NOTIFY_CLEANUP);
    pub const NOTIFY_ENUM_DIR: Self = Self(STATUS_NOTIFY_ENUM_DIR);
    pub const OBJECT_NAME_EXISTS: Self = Self(STATUS_OBJECT_NAME_EXISTS);
    pub const REPARSE: Self = Self(STATUS_REPARSE);

    /// Construct from a compile-time `NTSTATUS` constant; panics if `status < 0`.
    #[inline(always)]
    pub const fn new(status: NTSTATUS) -> Self {
        assert!(
            status >= 0,
            "NtSuccess requires NT_SUCCESS(status) (status >= 0)"
        );
        Self(status)
    }

    /// Total runtime split of an `NTSTATUS` into `Ok(NtSuccess)` (`>= 0`) or
    /// `Err(NtError)` (`< 0`). Never panics.
    #[inline(always)]
    pub const fn from_status(status: NTSTATUS) -> NtResult {
        if status >= 0 {
            Ok(Self(status))
        } else {
            Err(NtError(status))
        }
    }

    /// Underlying raw `NTSTATUS` value.
    #[inline(always)]
    pub const fn as_raw(self) -> NTSTATUS {
        self.0
    }
}

/// A negative `NTSTATUS` (`!NT_SUCCESS(status)` — Warning or Error band,
/// `0x8000_0000..=0xFFFF_FFFF`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct NtError(NTSTATUS);

impl NtError {
    /// Construct from a compile-time `NTSTATUS` constant; panics if `status >= 0`.
    #[inline(always)]
    pub const fn new(status: NTSTATUS) -> Self {
        assert!(
            status < 0,
            "NtError requires !NT_SUCCESS(status) (status < 0)"
        );
        Self(status)
    }

    /// Underlying raw `NTSTATUS` value.
    #[inline(always)]
    pub const fn as_raw(self) -> NTSTATUS {
        self.0
    }
}

impl TryFrom<NTSTATUS> for NtError {
    type Error = NtSuccess;

    /// Convert a raw `NTSTATUS` into [`NtError`] iff `status < 0`, otherwise
    /// returning `Err(NtSuccess)` so non-error statuses are never silently
    /// collapsed to `STATUS_UNSUCCESSFUL`.
    #[inline(always)]
    fn try_from(status: NTSTATUS) -> Result<Self, NtSuccess> {
        if status < 0 {
            Ok(Self(status))
        } else {
            Err(NtSuccess(status))
        }
    }
}

impl From<NtError> for NTSTATUS {
    #[inline(always)]
    fn from(err: NtError) -> Self {
        err.0
    }
}

impl core::fmt::LowerHex for NtError {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::LowerHex::fmt(&self.0, f)
    }
}

impl core::fmt::UpperHex for NtError {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::UpperHex::fmt(&self.0, f)
    }
}

impl core::fmt::LowerHex for NtSuccess {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::LowerHex::fmt(&self.0, f)
    }
}

impl core::fmt::UpperHex for NtSuccess {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::UpperHex::fmt(&self.0, f)
    }
}

/// Typed system-service return value separating `NT_SUCCESS` (`>= 0`) from
/// warning/error (`< 0`) statuses by type.
pub type NtResult = Result<NtSuccess, NtError>;

/// Flatten an [`NtResult`] back into its raw C-ABI `NTSTATUS` value.
#[inline(always)]
pub const fn into_status(res: NtResult) -> NTSTATUS {
    match res {
        Ok(s) => s.as_raw(),
        Err(e) => e.as_raw(),
    }
}

/// Compile-time-checked [`NtSuccess`] from a constant `NTSTATUS` (`>= 0`).
#[macro_export]
macro_rules! nt_ok {
    ($st:expr) => {
        const { $crate::status::NtSuccess::new($st) }
    };
}

/// Compile-time-checked [`NtError`] from a constant `NTSTATUS` (`< 0`).
#[macro_export]
macro_rules! nt_err {
    ($st:expr) => {
        const { $crate::status::NtError::new($st) }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nt_success_and_nt_error_partition_status_space() {
        assert_eq!(NtSuccess::SUCCESS.as_raw(), STATUS_SUCCESS);
        assert_eq!(
            NtSuccess::from_status(STATUS_SUCCESS),
            Ok(NtSuccess::SUCCESS)
        );
        assert_eq!(
            NtSuccess::from_status(STATUS_OBJECT_NAME_EXISTS),
            Ok(NtSuccess::OBJECT_NAME_EXISTS)
        );
        assert_eq!(
            NtSuccess::from_status(STATUS_BUFFER_OVERFLOW),
            Err(NtError::new(STATUS_BUFFER_OVERFLOW))
        );
        assert_eq!(
            NtSuccess::from_status(STATUS_ACCESS_DENIED),
            Err(NtError::new(STATUS_ACCESS_DENIED))
        );
        assert_eq!(
            NtError::try_from(STATUS_ACCESS_DENIED),
            Ok(NtError::new(STATUS_ACCESS_DENIED))
        );
        assert_eq!(NtError::try_from(STATUS_SUCCESS), Err(NtSuccess::SUCCESS));
        assert_eq!(
            NtError::try_from(STATUS_ALERTED),
            Err(NtSuccess::new(STATUS_ALERTED))
        );
        assert_eq!(crate::nt_ok!(STATUS_PENDING), NtSuccess::PENDING);
        assert_eq!(
            crate::nt_err!(STATUS_BUFFER_TOO_SMALL).as_raw(),
            STATUS_BUFFER_TOO_SMALL
        );
        let err = NtError::new(STATUS_ACCESS_DENIED);
        assert_eq!(NTSTATUS::from(err), STATUS_ACCESS_DENIED);
        assert_eq!(into_status(Ok(NtSuccess::PENDING)), STATUS_PENDING);
        assert_eq!(into_status(Err(err)), STATUS_ACCESS_DENIED);
        assert_eq!(std::format!("{err:x}"), "c0000022");
        assert_eq!(std::format!("{err:X}"), "C0000022");
        assert_eq!(std::format!("{:x}", NtSuccess::PENDING), "103");
        assert_eq!(
            std::format!("{:X}", NtSuccess::OBJECT_NAME_EXISTS),
            "40000000"
        );
    }

    #[test]
    fn values_are_those_of_ntstatus_h() {
        for (status, value) in [
            (STATUS_WAS_LOCKED, 0x4000_0019),
            (STATUS_NO_IMPERSONATION_TOKEN, 0xC000_005C),
            (STATUS_IO_REPARSE_TAG_INVALID, 0xC000_0276),
            (STATUS_IO_REPARSE_DATA_INVALID, 0xC000_0278),
            (STATUS_TRANSACTION_NOT_ACTIVE, 0xC019_0003),
            (STATUS_TM_INITIALIZATION_FAILED, 0xC019_0004),
            (STATUS_TRANSACTION_REQUEST_NOT_VALID, 0xC019_0013),
            (STATUS_TRANSACTION_ALREADY_ABORTED, 0xC019_0015),
            (STATUS_TRANSACTION_ALREADY_COMMITTED, 0xC019_0016),
            (STATUS_TRANSACTIONMANAGER_NOT_ONLINE, 0xC019_0052),
        ] {
            assert_eq!(status as u32, value);
        }
    }

    #[test]
    fn success_classes() {
        assert!(nt_success(STATUS_SUCCESS) && nt_success(STATUS_PENDING));
        assert!(
            nt_success(STATUS_IMAGE_MACHINE_TYPE_MISMATCH),
            "0x4... is informational"
        );
        assert!(!nt_success(STATUS_BUFFER_OVERFLOW), "0x8... is a warning");
        assert!(!nt_success(STATUS_END_OF_FILE));
        assert_eq!(STATUS_END_OF_FILE as u32, 0xC000_0011);
    }

    #[test]
    fn only_the_top_class_is_an_error() {
        assert!(nt_error(STATUS_END_OF_FILE));
        assert!(nt_error(STATUS_INSUFFICIENT_RESOURCES));
        assert!(nt_error(-1));
        // A warning returns data; an informational code is a success.
        assert!(!nt_error(STATUS_BUFFER_OVERFLOW));
        assert!(!nt_error(STATUS_IMAGE_MACHINE_TYPE_MISMATCH));
        assert!(!nt_error(STATUS_SUCCESS));
        assert!(!nt_error(STATUS_PENDING));
        // The boundaries of the four classes.
        assert!(!nt_error(0x3FFF_FFFF));
        assert!(!nt_error(0x7FFF_FFFF));
        assert!(!nt_error(err(0xBFFF_FFFF)));
        assert!(nt_error(err(0xC000_0000)));
        // Every status is a success, an error, or a warning between.
        for status in [0, 0x103, err(0x8000_0005), err(0xC000_0001)] {
            assert!(!(nt_success(status) && nt_error(status)));
        }
        // The constants are built at compile time; build one at run time
        // too, so the conversion is seen to keep every bit.
        let bits = std::hint::black_box(0xC000_009Au32);
        assert_eq!(err(bits), STATUS_INSUFFICIENT_RESOURCES);
        assert_eq!(err(bits) as u32, bits);
    }
}
