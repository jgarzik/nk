//! `RtlNtStatusToDosErrorNoTeb`: the Windows error code a status code
//! stands for, by the pinned kernel's rules and its table
//! (`doserror_table.rs`, made by `tools/doserror.py`).

#[path = "doserror_table.rs"]
mod table;

/// `ERROR_IO_PENDING`, for `STATUS_PENDING`.
const ERROR_IO_PENDING: u32 = 997;
/// `ERROR_MR_MID_NOT_FOUND`: a status the table does not know.
const ERROR_MR_MID_NOT_FOUND: u32 = 317;
const STATUS_PENDING: u32 = 0x103;
/// The bit of a code a customer defines.
const CUSTOMER: u32 = 1 << 29;
/// `FACILITY_WIN32`, in a status code's facility field.
const FACILITY_WIN32: u32 = 7 << 16;

/// The Windows error code for `status`.
pub fn dos_error(status: u32) -> u32 {
    if status == 0 {
        return 0;
    }
    if status == STATUS_PENDING {
        return ERROR_IO_PENDING;
    }
    if status & CUSTOMER != 0 {
        return status;
    }
    // A Windows error wrapped as a warning or an error status.
    if status & 0x00FF_0000 == FACILITY_WIN32 && matches!(status >> 24, 0x80 | 0xC0) {
        return status & 0xFFFF;
    }
    // Severity 0xD is looked up as 0xC.
    let code = if status & 0xF000_0000 == 0xD000_0000 {
        status & 0xCFFF_FFFF
    } else {
        status
    };
    let at = table::RUNS.partition_point(|&(base, ..)| base <= code);
    if let Some(&(base, count, width, index)) = at.checked_sub(1).map(|i| &table::RUNS[i])
        && code - base < u32::from(count)
    {
        let offset = (code - base) as usize;
        let index = usize::from(index);
        return if width == 1 {
            u32::from(table::ENTRIES[index + offset])
        } else {
            let low = table::ENTRIES[index + 2 * offset];
            let high = table::ENTRIES[index + 2 * offset + 1];
            u32::from(high) << 16 | u32::from(low)
        };
    }
    // Facility 1, the debugger's: its codes carry their error.
    if code & 0xFFFF_0000 == 0xC001_0000 {
        return code & 0xFFFF;
    }
    ERROR_MR_MID_NOT_FOUND
}

/// [`RtlMapSecurityErrorToNtStatus`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlmapsecurityerrortontstatus):
/// translate a `SECURITY_STATUS` (`SEC_E_*` / `SEC_I_*` HRESULT) into its
/// Windows `NTSTATUS` equivalent.
pub const fn map_security_error(security_error: i32) -> i32 {
    match security_error as u32 {
        0x0000_0000 => 0x0000_0000,           // SEC_E_OK -> STATUS_SUCCESS
        0x0009_0312 => 0x0009_0312,           // SEC_I_CONTINUE_NEEDED
        0x0009_0313 => 0x0009_0313,           // SEC_I_COMPLETE_NEEDED
        0x0009_0314 => 0x0009_0314,           // SEC_I_COMPLETE_AND_CONTINUE
        0x0009_0315 => 0x0009_0315,           // SEC_I_LOCAL_LOGON
        0x0009_0317 => 0x0009_0317,           // SEC_I_CONTEXT_EXPIRED
        0x0009_0320 => 0x0009_0320,           // SEC_I_INCOMPLETE_CREDENTIALS
        0x0009_0321 => 0x0009_0321,           // SEC_I_RENEGOTIATE
        0x8009_0300 => 0xC000_009Au32 as i32, // SEC_E_INSUFFICIENT_MEMORY -> STATUS_INSUFFICIENT_RESOURCES
        0x8009_0301 => 0xC000_0008u32 as i32, // SEC_E_INVALID_HANDLE -> STATUS_INVALID_HANDLE
        0x8009_0302 => 0xC000_00BBu32 as i32, // SEC_E_UNSUPPORTED_FUNCTION -> STATUS_NOT_SUPPORTED
        0x8009_0303 => 0xC000_00DFu32 as i32, // SEC_E_TARGET_UNKNOWN -> STATUS_BAD_NETWORK_PATH
        0x8009_0304 => 0xC000_00E5u32 as i32, // SEC_E_INTERNAL_ERROR -> STATUS_INTERNAL_ERROR
        0x8009_0305 => 0xC000_00FEu32 as i32, // SEC_E_SECPKG_NOT_FOUND -> STATUS_NO_SUCH_PACKAGE
        0x8009_0306 => 0xC000_009Au32 as i32, // SEC_E_NOT_OWNER -> STATUS_INSUFFICIENT_RESOURCES
        0x8009_0308 => 0xC000_000Du32 as i32, // SEC_E_INVALID_TOKEN -> STATUS_INVALID_PARAMETER
        0x8009_030B => 0xC000_0022u32 as i32, // SEC_E_NO_IMPERSONATION -> STATUS_ACCESS_DENIED
        0x8009_030C => 0xC000_006Du32 as i32, // SEC_E_LOGON_DENIED -> STATUS_LOGON_FAILURE
        0x8009_030D => 0xC000_005Eu32 as i32, // SEC_E_UNKNOWN_CREDENTIALS -> STATUS_NO_LOGON_SERVERS
        0x8009_030E => 0xC000_006Du32 as i32, // SEC_E_NO_CREDENTIALS -> STATUS_LOGON_FAILURE
        0x8009_030F => 0xC000_000Du32 as i32, // SEC_E_MESSAGE_ALTERED -> STATUS_INVALID_PARAMETER
        0x8009_0310 => 0xC000_000Du32 as i32, // SEC_E_OUT_OF_SEQUENCE -> STATUS_INVALID_PARAMETER
        0x8009_0311 => 0xC000_005Eu32 as i32, // SEC_E_NO_AUTHENTICATING_AUTHORITY -> STATUS_NO_LOGON_SERVERS
        0x8009_0316 => 0xC000_000Du32 as i32, // SEC_E_BAD_PKGID -> STATUS_INVALID_PARAMETER
        0x8009_0317 => 0xC000_0193u32 as i32, // SEC_E_CONTEXT_EXPIRED -> STATUS_ACCOUNT_EXPIRED
        0x8009_0318 => 0xC000_0023u32 as i32, // SEC_E_INCOMPLETE_MESSAGE -> STATUS_BUFFER_TOO_SMALL
        0x8009_0320 => 0xC000_0023u32 as i32, // SEC_E_INCOMPLETE_CREDENTIALS -> STATUS_BUFFER_TOO_SMALL
        0x8009_0321 => 0xC000_0023u32 as i32, // SEC_E_BUFFER_TOO_SMALL -> STATUS_BUFFER_TOO_SMALL
        0x8009_0322 => 0xC000_006Du32 as i32, // SEC_E_WRONG_PRINCIPAL -> STATUS_LOGON_FAILURE
        0x8009_0324 => 0xC000_0133u32 as i32, // SEC_E_TIME_SKEW -> STATUS_TIME_DIFFERENCE_AT_DC
        0x8009_0325 => 0xC000_018Bu32 as i32, // SEC_E_UNTRUSTED_ROOT -> STATUS_NO_TRUST_SAM_ACCOUNT
        0x8009_0326 => 0xC000_000Du32 as i32, // SEC_E_ILLEGAL_MESSAGE -> STATUS_INVALID_PARAMETER
        0x8009_0327 => 0xC000_006Du32 as i32, // SEC_E_CERT_UNKNOWN -> STATUS_LOGON_FAILURE
        0x8009_0328 => 0xC000_0193u32 as i32, // SEC_E_CERT_EXPIRED -> STATUS_ACCOUNT_EXPIRED
        0x8009_0329 => 0xC000_0001u32 as i32, // SEC_E_ENCRYPT_FAILURE -> STATUS_UNSUCCESSFUL
        0x8009_0330 => 0xC000_0001u32 as i32, // SEC_E_DECRYPT_FAILURE -> STATUS_UNSUCCESSFUL
        0x8009_0331 => 0xC000_00BBu32 as i32, // SEC_E_ALGORITHM_MISMATCH -> STATUS_NOT_SUPPORTED
        0x8009_0332 => 0xC000_006Du32 as i32, // SEC_E_SECURITY_QOS_FAILED -> STATUS_LOGON_FAILURE
        0x8009_0342 => 0xC000_0022u32 as i32, // SEC_E_SMARTCARD_LOGON_REQUIRED -> STATUS_ACCESS_DENIED
        0x8009_035C => 0xC000_005Eu32 as i32, // SEC_E_NO_PA_DATA -> STATUS_NO_LOGON_SERVERS
        _ => security_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_before_the_table() {
        assert_eq!(dos_error(0), 0);
        assert_eq!(dos_error(0x103), 997);
        assert_eq!(dos_error(0xE000_1234), 0xE000_1234, "customer code");
        assert_eq!(dos_error(0x8007_0005), 5, "a Windows error as a warning");
        assert_eq!(dos_error(0xC007_0057), 87);
        assert_eq!(dos_error(0xC001_0042), 0x42, "the debugger's facility");
        assert_eq!(dos_error(0xC0FF_FFF0), 317, "not in the table");
    }

    #[test]
    fn the_table_as_windows_documents_it() {
        // Microsoft's mapping, as winerror.h and ntstatus.h name them.
        for (status, error) in [
            (0xC000_0001u32, 31u32), // STATUS_UNSUCCESSFUL: ERROR_GEN_FAILURE
            (0xC000_0005, 998),      // STATUS_ACCESS_VIOLATION: ERROR_NOACCESS
            (0xC000_000D, 87),       // STATUS_INVALID_PARAMETER
            (0xC000_0017, 8),        // STATUS_NO_MEMORY: ERROR_NOT_ENOUGH_MEMORY
            (0xC000_0022, 5),        // STATUS_ACCESS_DENIED
            (0xC000_0034, 2),        // STATUS_OBJECT_NAME_NOT_FOUND: ERROR_FILE_NOT_FOUND
            (0xC000_003A, 3),        // STATUS_OBJECT_PATH_NOT_FOUND
            (0xC000_009A, 1450),     // STATUS_INSUFFICIENT_RESOURCES
            (0xC000_00BB, 50),       // STATUS_NOT_SUPPORTED
            (0x8000_0005, 234),      // STATUS_BUFFER_OVERFLOW: ERROR_MORE_DATA
            (0xC000_0023, 122),      // STATUS_BUFFER_TOO_SMALL
            (0xD000_0022, 5),        // looked up as 0xC000_0022
        ] {
            assert_eq!(dos_error(status), error, "{status:#x}");
        }
    }

    #[test]
    fn the_table_is_sorted() {
        for pair in table::RUNS.windows(2) {
            assert!(pair[0].0 + u32::from(pair[0].1) <= pair[1].0);
        }
    }

    #[test]
    fn security_error_mapping() {
        assert_eq!(map_security_error(0), 0);
        assert_eq!(map_security_error(0x0009_0312), 0x0009_0312);
        assert_eq!(
            map_security_error(0x8009_0300u32 as i32),
            0xC000_009Au32 as i32
        );
        assert_eq!(
            map_security_error(0x8009_0301u32 as i32),
            0xC000_0008u32 as i32
        );
        assert_eq!(
            map_security_error(0x8009_0302u32 as i32),
            0xC000_00BBu32 as i32
        );
        assert_eq!(
            map_security_error(0x8009_0305u32 as i32),
            0xC000_00FEu32 as i32
        );
        assert_eq!(
            map_security_error(0x8009_030Cu32 as i32),
            0xC000_006Du32 as i32
        );
        assert_eq!(
            map_security_error(0x8009_0321u32 as i32),
            0xC000_0023u32 as i32
        );
        assert_eq!(
            map_security_error(0x8009_0324u32 as i32),
            0xC000_0133u32 as i32
        );
        // Unknown status passes through unchanged.
        assert_eq!(
            map_security_error(0xC000_000Du32 as i32),
            0xC000_000Du32 as i32
        );
    }

    #[test]
    fn all_security_status_codes_map_to_expected_ntstatus() {
        let cases: &[(u32, u32)] = &[
            (0x0009_0313, 0x0009_0313), // SEC_I_COMPLETE_NEEDED
            (0x0009_0314, 0x0009_0314), // SEC_I_COMPLETE_AND_CONTINUE
            (0x0009_0315, 0x0009_0315), // SEC_I_LOCAL_LOGON
            (0x0009_0317, 0x0009_0317), // SEC_I_CONTEXT_EXPIRED
            (0x0009_0320, 0x0009_0320), // SEC_I_INCOMPLETE_CREDENTIALS
            (0x0009_0321, 0x0009_0321), // SEC_I_RENEGOTIATE
            (0x8009_0303, 0xC000_00DF), // SEC_E_TARGET_UNKNOWN
            (0x8009_0304, 0xC000_00E5), // SEC_E_INTERNAL_ERROR
            (0x8009_0306, 0xC000_009A), // SEC_E_NOT_OWNER
            (0x8009_0308, 0xC000_000D), // SEC_E_INVALID_TOKEN
            (0x8009_030B, 0xC000_0022), // SEC_E_NO_IMPERSONATION
            (0x8009_030D, 0xC000_005E), // SEC_E_UNKNOWN_CREDENTIALS
            (0x8009_030E, 0xC000_006D), // SEC_E_NO_CREDENTIALS
            (0x8009_030F, 0xC000_000D), // SEC_E_MESSAGE_ALTERED
            (0x8009_0310, 0xC000_000D), // SEC_E_OUT_OF_SEQUENCE
            (0x8009_0311, 0xC000_005E), // SEC_E_NO_AUTHENTICATING_AUTHORITY
            (0x8009_0316, 0xC000_000D), // SEC_E_BAD_PKGID
            (0x8009_0317, 0xC000_0193), // SEC_E_CONTEXT_EXPIRED
            (0x8009_0318, 0xC000_0023), // SEC_E_INCOMPLETE_MESSAGE
            (0x8009_0320, 0xC000_0023), // SEC_E_INCOMPLETE_CREDENTIALS
            (0x8009_0322, 0xC000_006D), // SEC_E_WRONG_PRINCIPAL
            (0x8009_0325, 0xC000_018B), // SEC_E_UNTRUSTED_ROOT
            (0x8009_0326, 0xC000_000D), // SEC_E_ILLEGAL_MESSAGE
            (0x8009_0327, 0xC000_006D), // SEC_E_CERT_UNKNOWN
            (0x8009_0328, 0xC000_0193), // SEC_E_CERT_EXPIRED
            (0x8009_0329, 0xC000_0001), // SEC_E_ENCRYPT_FAILURE
            (0x8009_0330, 0xC000_0001), // SEC_E_DECRYPT_FAILURE
            (0x8009_0331, 0xC000_00BB), // SEC_E_ALGORITHM_MISMATCH
            (0x8009_0332, 0xC000_006D), // SEC_E_SECURITY_QOS_FAILED
            (0x8009_0342, 0xC000_0022), // SEC_E_SMARTCARD_LOGON_REQUIRED
            (0x8009_035C, 0xC000_005E), // SEC_E_NO_PA_DATA
        ];
        for &(sec, nt) in cases {
            assert_eq!(map_security_error(sec as i32), nt as i32, "{sec:#010x}");
        }
    }
}
