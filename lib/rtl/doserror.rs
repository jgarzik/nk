//! `RtlNtStatusToDosErrorNoTeb`: the Windows error code a status code
//! stands for, and `RtlMapSecurityErrorToNtStatus`.
//!
//! `ntdll.dll` exports both routines. `oracle/user/doserror.txt` holds what
//! Windows 10 19045.2006 answered for every status code there is; NK's table
//! (`doserror_table.rs`) is made of it by `tools/doserror.py`.

#[path = "doserror_table.rs"]
mod table;

/// `ERROR_MR_MID_NOT_FOUND`: a status with no error code of its own.
const ERROR_MR_MID_NOT_FOUND: u32 = 317;
/// The bit of a code a customer defines.
const CUSTOMER: u32 = 1 << 29;

/// The Windows error code for `status`.
pub fn dos_error(status: u32) -> u32 {
    if status & CUSTOMER != 0 {
        return status;
    }
    // Severity 0xD is looked up as 0xC, but for facility 7, the Windows
    // errors.
    let code = match status >> 16 {
        0xD007 => return ERROR_MR_MID_NOT_FOUND,
        0xD000..=0xDFFF => status - 0x1000_0000,
        _ => status,
    };
    let at = table::RUNS.partition_point(|&(first, ..)| first <= code);
    match at.checked_sub(1).map(|at| table::RUNS[at]) {
        Some((first, count, error, grows)) if code - first < count => {
            error + if grows { code - first } else { 0 }
        }
        _ => ERROR_MR_MID_NOT_FOUND,
    }
}

/// [`RtlMapSecurityErrorToNtStatus`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlmapsecurityerrortontstatus):
/// the status for a `SECURITY_STATUS` (`winerror.h`'s `SEC_E_*`). A code
/// Windows has no status for is given back as it is.
pub const fn map_security_error(security_error: i32) -> i32 {
    let status: u32 = match security_error as u32 {
        0x8009_0300 => 0xC000_009A, // SEC_E_INSUFFICIENT_MEMORY
        0x8009_0301 => 0xC000_0008, // SEC_E_INVALID_HANDLE
        0x8009_0302 => 0xC000_00BB, // SEC_E_UNSUPPORTED_FUNCTION
        0x8009_0303 => 0xC000_00BE, // SEC_E_TARGET_UNKNOWN
        0x8009_0304 => 0xC000_00E5, // SEC_E_INTERNAL_ERROR
        0x8009_0305 => 0xC000_00FE, // SEC_E_SECPKG_NOT_FOUND
        0x8009_0306 => 0xC000_0061, // SEC_E_NOT_OWNER
        0x8009_0307 => 0xC000_00FE, // SEC_E_CANNOT_INSTALL
        0x8009_0308 => 0xC000_000D, // SEC_E_INVALID_TOKEN
        0x8009_0309 => 0xC000_000D, // SEC_E_CANNOT_PACK
        0x8009_030A => 0xC000_00BB, // SEC_E_QOP_NOT_SUPPORTED
        0x8009_030B => 0xC000_010D, // SEC_E_NO_IMPERSONATION
        0x8009_030C => 0xC000_006D, // SEC_E_LOGON_DENIED
        0x8009_030D => 0xC000_005F, // SEC_E_UNKNOWN_CREDENTIALS
        0x8009_030E => 0xC000_005F, // SEC_E_NO_CREDENTIALS
        0x8009_030F => 0xC000_0022, // SEC_E_MESSAGE_ALTERED
        0x8009_0310 => 0xC000_0022, // SEC_E_OUT_OF_SEQUENCE
        0x8009_0311 => 0xC000_005E, // SEC_E_NO_AUTHENTICATING_AUTHORITY
        0x8009_0316 => 0xC000_00FE, // SEC_E_BAD_PKGID
        0x8009_0324 => 0xC000_0133, // SEC_E_TIME_SKEW
        0x8009_0331 => 0xC000_00BB, // SEC_E_ALGORITHM_MISMATCH
        0x8009_035D => 0xC000_000D,
        _ => return security_error,
    };
    status as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRANSCRIPT: &str = include_str!("../../oracle/user/doserror.txt");

    fn hex(text: &str) -> u32 {
        u32::from_str_radix(text, 16).unwrap()
    }

    /// The ends of every run Windows answered with, and the codes around
    /// it.
    #[test]
    fn every_run_as_windows_answers_it() {
        let runs: Vec<(u32, u32, u32, bool)> = TRANSCRIPT
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split(' ').collect();
                let [first, last, error, step] = fields[..] else {
                    return None;
                };
                let error = error.parse().ok()?;
                Some((hex(first), hex(last), error, step == "+"))
            })
            .collect();
        assert!(!runs.is_empty());
        let answered = |code: u32| {
            runs.iter()
                .find(|(first, last, ..)| (*first..=*last).contains(&code))
                .map_or(317, |&(first, _, error, grows)| {
                    error + if grows { code - first } else { 0 }
                })
        };
        for &(first, last, ..) in &runs {
            for code in [first.wrapping_sub(1), first, last, last.wrapping_add(1)] {
                if code & CUSTOMER == 0 {
                    assert_eq!(dos_error(code), answered(code), "{code:#x}");
                }
            }
        }
    }

    #[test]
    fn a_customers_code_is_its_own_error() {
        assert_eq!(dos_error(0xE000_1234), 0xE000_1234);
        assert_eq!(dos_error(0x2000_0000), 0x2000_0000);
    }

    #[test]
    fn a_windows_error_is_unwrapped() {
        assert_eq!(dos_error(0x8007_0005), 5);
        assert_eq!(dos_error(0xC007_0057), 87);
        assert_eq!(dos_error(0xD007_0057), 317);
    }

    /// Every code of facility 9, of either sign, as Windows maps it.
    #[test]
    fn security_errors_as_windows_maps_them() {
        let mapped: Vec<(u32, u32)> = TRANSCRIPT
            .lines()
            .filter_map(|line| line.strip_prefix("security "))
            .map(|line| line.split_once(' ').unwrap())
            .map(|(error, status)| (hex(error), hex(status)))
            .collect();
        assert!(!mapped.is_empty());
        let others = (0x0009_0000..=0x0009_FFFF).chain(0x8009_0000..=0x8009_FFFF);
        for error in others.chain(mapped.iter().map(|&(error, _)| error)) {
            let status = mapped
                .iter()
                .find(|&&(from, _)| from == error)
                .map_or(error, |&(_, status)| status);
            assert_eq!(
                map_security_error(error as i32) as u32,
                status,
                "{error:#x}"
            );
        }
    }
}
