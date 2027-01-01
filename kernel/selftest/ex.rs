//! Tests of the executive's locks, lists and timers, called the way a
//! driver calls them: through the exports, on memory of the caller's.

use crate::executive::{lookaside, pushlock, resource, slist, timer, uuid};
use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};
use core::fmt::Display;

pub(super) static GROUP: Group = Group {
    names: &[
        "ex.pushlock.words",
        "ex.pushlock.hand-over",
        "ex.pushlock.readers",
        "ex.pushlock.contention",
        "ex.slist.swap",
        "ex.slist.order",
        "ex.slist.contention",
        "ex.pool.variants",
        "ex.lookaside.fields",
        "ex.lookaside.cache",
        "ex.lookaside.routines",
        "ex.resource.recursion",
        "ex.resource.hand-over",
        "ex.resource.starve",
        "ex.resource.table",
        "ex.resource.contention",
        "ex.timer.callback",
        "ex.timer.periodic",
        "ex.timer.delete",
        "ex.timer.wait",
        "ex.timer.internal",
        "ex.pool.raise",
        "ex.uuid.fields",
        "ex.uuid.unique",
        "ex.licence-values",
        "ex.wer-start-callout",
        "ex.prefetcher-absent",
        "ex.install-ui-language",
        "ex.timezone",
    ],
    run,
    manual: false,
};

fn counted<N: Display>(r: &mut Report, name: &str, what: &str, result: Result<N, &'static str>) {
    match result {
        Ok(n) => r.ok_with(name, format_args!("{what} {n}")),
        Err(why) => r.fail(name, format_args!("{why}")),
    }
}

/// `ZwQueryLicenseValue` parameter rules (inferred; unmeasured, see
/// `doc/BUGS.md`): a name and a result-size pointer are required, and a
/// data length needs a buffer. A name the boot's product policy does
/// not hold is unknown.
fn licence_values() -> Result<(), &'static str> {
    use crate::syscall::zw::ZwQueryLicenseValue;
    use nk_ntabi::io::UNICODE_STRING;
    use nk_ntabi::status::{STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND};
    let mut text: [u16; 4] = [b'N'.into(), b'k'.into(), b'-'.into(), b'X'.into()];
    let name = UNICODE_STRING {
        Length: 8,
        MaximumLength: 8,
        Buffer: text.as_mut_ptr(),
    };
    let empty = UNICODE_STRING {
        Length: 0,
        MaximumLength: 8,
        Buffer: text.as_mut_ptr(),
    };
    let (mut kind, mut size, mut data) = (0u32, 0u32, [0u8; 4]);
    let none: *mut u32 = core::ptr::null_mut();
    let kind: *mut u32 = &raw mut kind;
    let size: *mut u32 = &raw mut size;
    let data = data.as_mut_ptr().cast();
    let query = |name: *const UNICODE_STRING, data, len, size| {
        // SAFETY: each name is null or a counted string over a local; each
        // output is null or a local of the size given.
        unsafe { ZwQueryLicenseValue(name, kind, data, len, size) }
    };
    let unknown = query(&raw const name, data, 4, size);
    let no_size = query(&raw const name, none.cast(), 0, none);
    let no_name = query(core::ptr::null(), none.cast(), 0, size);
    let no_buffer = query(&raw const name, none.cast(), 4, size);
    let no_text = query(&raw const empty, none.cast(), 0, size);
    if unknown != STATUS_OBJECT_NAME_NOT_FOUND {
        return Err("a licence value the policy does not hold was not reported as unknown");
    }
    if [no_size, no_name, no_buffer, no_text]
        .iter()
        .any(|&st| st != STATUS_INVALID_PARAMETER)
    {
        kprintln!(
            "selftest: licence values: {no_size:#x} {no_name:#x} {no_buffer:#x} {no_text:#x}"
        );
        return Err("a licence query without a name, size slot or buffer was not refused");
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    r.check("ex.pushlock.words", pushlock::words_test);
    counted(
        r,
        "ex.pushlock.hand-over",
        "pairings:",
        pushlock::hand_over_test(),
    );
    counted(
        r,
        "ex.pushlock.readers",
        "let in together:",
        pushlock::readers_test(),
    );
    counted(
        r,
        "ex.pushlock.contention",
        "writes:",
        pushlock::contention_test(),
    );
    r.check("ex.slist.swap", slist::swap_test);
    match slist::order_test() {
        Ok(header) => r.ok_with("ex.slist.order", format_args!("header ends {header:#010x}")),
        Err(why) => r.fail("ex.slist.order", format_args!("{why}")),
    }
    counted(
        r,
        "ex.slist.contention",
        "entries taken:",
        slist::contention_test(),
    );
    counted(
        r,
        "ex.pool.variants",
        "blocks:",
        crate::memory::pool::variants_test(),
    );
    r.check("ex.lookaside.fields", lookaside::fields_test);
    counted(
        r,
        "ex.lookaside.cache",
        "blocks kept:",
        lookaside::cache_test(),
    );
    counted(
        r,
        "ex.lookaside.routines",
        "calls of the list's own routines:",
        lookaside::routines_test(),
    );
    counted(
        r,
        "ex.resource.recursion",
        "acquisitions:",
        resource::recursion_test(),
    );
    r.check("ex.resource.hand-over", resource::hand_over_test);
    r.check("ex.resource.starve", resource::starve_test);
    counted(
        r,
        "ex.resource.table",
        "owner table entries:",
        resource::table_test(),
    );
    counted(
        r,
        "ex.resource.contention",
        "writes:",
        resource::contention_test(),
    );
    counted(r, "ex.timer.callback", "callbacks:", timer::callback_test());
    counted(r, "ex.timer.periodic", "callbacks:", timer::periodic_test());
    r.check("ex.timer.internal", timer::internal_test);
    counted(
        r,
        "ex.timer.delete",
        "timers deleted:",
        timer::delete_test(),
    );
    r.check("ex.timer.wait", timer::wait_test);
    r.check("ex.pool.raise", pool_raise);
    r.check("ex.uuid.fields", uuid::fields_test);
    counted(r, "ex.uuid.unique", "UUIDs:", uuid::unique_test());
    r.check("ex.licence-values", licence_values);
    r.check("ex.wer-start-callout", wer_start_callout);
    r.check("ex.prefetcher-absent", prefetcher_absent);
    r.check("ex.install-ui-language", install_ui_language);
    r.check("ex.timezone", timezone_test);
}

/// `NtFlushInstallUILanguage`, as `winlogon.exe` calls it when it starts:
/// the install UI language is confirmed with either flag and stays what it
/// was; a language that is not installed is refused with
/// `STATUS_UNSUCCESSFUL`, as on Windows 10.
fn install_ui_language() -> Result<(), &'static str> {
    use crate::syscall::nt::{NtFlushInstallUILanguage, NtQueryInstallUILanguage};
    use nk_ntabi::status::{STATUS_SUCCESS, STATUS_UNSUCCESSFUL};
    let mut installed = 0u16;
    // SAFETY: the language is written to this stack.
    if unsafe { NtQueryInstallUILanguage(&raw mut installed) } != STATUS_SUCCESS {
        return Err("no install UI language");
    }
    if NtFlushInstallUILanguage(installed.into(), 0) != STATUS_SUCCESS
        || NtFlushInstallUILanguage(installed.into(), 1) != STATUS_SUCCESS
    {
        return Err("the install UI language was not confirmed");
    }
    let other = if installed == 0x0407 { 0x0409 } else { 0x0407 };
    if NtFlushInstallUILanguage(other, 0) != STATUS_UNSUCCESSFUL
        || NtFlushInstallUILanguage(0, 0) != STATUS_UNSUCCESSFUL
    {
        return Err("a language that is not installed was not refused");
    }
    let mut after = 0u16;
    // SAFETY: the language is written to this stack.
    if unsafe { NtQueryInstallUILanguage(&raw mut after) } != STATUS_SUCCESS || after != installed {
        return Err("the install UI language changed");
    }
    Ok(())
}

/// `SystemPrefetcherInformation` (56) set from kernel mode, as
/// `rdyboost.sys` sets the boot phase when its boot plan times out: NK
/// has no prefetcher, and says so with a status instead of stopping.
fn prefetcher_absent() -> Result<(), &'static str> {
    use crate::syscall::zw::ZwSetSystemInformation;
    /// `PREFETCHER_INFORMATION`: version 1, the magic, the boot-phase
    /// class, and a four-byte value.
    #[repr(C)]
    struct Request {
        version: u32,
        magic: u32,
        class: u32,
        value: *mut u32,
        length: u32,
    }
    let mut phase = 1u32;
    let mut request = Request {
        version: 1,
        magic: u32::from_le_bytes(*b"Chuk"),
        class: 3,
        value: &raw mut phase,
        length: 4,
    };
    // SAFETY: the request and its value are on this stack.
    let status = unsafe {
        ZwSetSystemInformation(56, (&raw mut request).cast(), size_of::<Request>() as u32)
    };
    if status != nk_ntabi::status::STATUS_NOT_SUPPORTED {
        return Err("the prefetcher's absence was not reported as STATUS_NOT_SUPPORTED");
    }
    Ok(())
}

/// `SystemWin32WerStartCallout` (177; unmeasured kernel-only contract,
/// `doc/BUGS.md`): no buffer means the caller, an 8-byte buffer holds a
/// process handle, any other length is wrong. The System process is in no
/// session, so there is
/// no Win32 subsystem to tell, and the answer is success.
fn wer_start_callout() -> Result<(), &'static str> {
    use crate::syscall::zw::ZwSetSystemInformation;
    use nk_ntabi::status::{STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_SUCCESS};
    const CLASS: u32 = 177;
    let set = |buffer: *mut core::ffi::c_void, length: u32| {
        // SAFETY: `buffer` is null or holds `length` bytes on this stack.
        unsafe { ZwSetSystemInformation(CLASS, buffer, length) }
    };
    if set(core::ptr::null_mut(), 0) != STATUS_SUCCESS {
        return Err("the caller's own start was refused");
    }
    let mut handle: u64 = u64::MAX;
    if set((&raw mut handle).cast(), 8) != STATUS_SUCCESS {
        return Err("a start for the current process's handle was refused");
    }
    if set((&raw mut handle).cast(), 4) != STATUS_INFO_LENGTH_MISMATCH {
        return Err("a 4-byte buffer was taken");
    }
    let mut bogus: u64 = 0x7ff0;
    if set((&raw mut bogus).cast(), 8) != STATUS_INVALID_HANDLE {
        return Err("a handle that names nothing was taken");
    }
    Ok(())
}

/// More than any pool holds.
const TOO_MUCH: usize = 1 << 46;
const TAG: u32 = u32::from_le_bytes(*b"NkPr");
/// `PagedPool`, and the two flag bits that say what failure looks like.
const PAGED: u32 = 1;
const QUOTA_FAIL_INSTEAD_OF_RAISE: u32 = 8;
const RAISE_IF_ALLOCATION_FAILURE: u32 = 16;

/// # Safety
/// None: a body for `except::raises`.
unsafe extern "C" fn with_quota(pool_type: usize) {
    crate::memory::exports::ExAllocatePoolWithQuotaTag(pool_type as u32, TOO_MUCH, TAG);
}

/// # Safety
/// None: a body for `except::raises`.
unsafe extern "C" fn with_tag(pool_type: usize) {
    crate::memory::exports::ExAllocatePoolWithTag(pool_type as u32, TOO_MUCH, TAG);
}

/// An allocation that cannot be made raises
/// `STATUS_INSUFFICIENT_RESOURCES` in its caller where Microsoft says
/// it does, and returns null where the caller asked for that.
fn pool_raise() -> Result<(), &'static str> {
    let no_memory = nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES as u32;
    super::except::raises(with_quota, PAGED as usize, no_memory)?;
    super::except::raises(
        with_tag,
        (PAGED | RAISE_IF_ALLOCATION_FAILURE) as usize,
        no_memory,
    )?;
    if !crate::memory::exports::ExAllocatePoolWithQuotaTag(
        PAGED | QUOTA_FAIL_INSTEAD_OF_RAISE,
        TOO_MUCH,
        TAG,
    )
    .is_null()
        || !crate::memory::exports::ExAllocatePoolWithTag(PAGED, TOO_MUCH, TAG).is_null()
    {
        return Err("more memory than there is was allocated");
    }
    Ok(())
}

/// Non-zero `TimeZoneInformation` registry values propagate consistently to
/// `KUSER_SHARED_DATA.TimeZoneBias`, `ExSystemTimeToLocalTime`,
/// `ExLocalTimeToSystemTime`, `SystemTimeOfDayInformation` (3),
/// `SystemTimeZoneInformation` (44), and `SystemDynamicTimeZoneInformation` (102).
fn timezone_test() -> Result<(), &'static str> {
    use crate::syscall::zw::ZwQuerySystemInformation;
    use nk_ntabi::ke::{SHARED_DATA, SHARED_TIME_ZONE_BIAS};
    use nk_ntabi::status::STATUS_SUCCESS;

    const KEY: &str = "Machine\\System\\CurrentControlSet\\Control\\TimeZoneInformation";
    const ACTIVE_BIAS_MIN: i32 = 240;
    const BASE_BIAS_MIN: i32 = 300;
    const DAYLIGHT_BIAS_MIN: i32 = -60;
    const EXPECTED_BIAS_100NS: i64 = (ACTIVE_BIAS_MIN as i64) * 600_000_000;
    const STD_START: [u8; 16] = [0, 0, 11, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0];
    const DST_START: [u8; 16] = [0, 0, 3, 0, 0, 0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0];
    let std_name = b"E\0S\0T\0\0\0";
    let dst_name = b"E\0D\0T\0\0\0";
    let key_name = b"E\0a\0s\0t\0e\0r\0n\0\0\0";

    let active_bytes = ACTIVE_BIAS_MIN.to_le_bytes();
    let base_bytes = BASE_BIAS_MIN.to_le_bytes();
    let std_bias_bytes = 0i32.to_le_bytes();
    let dst_bias_bytes = DAYLIGHT_BIAS_MIN.to_le_bytes();
    let dyn_disabled = 1u32.to_le_bytes();

    crate::registry::write_path(
        KEY,
        &[
            ("ActiveTimeBias", 4, &active_bytes),
            ("Bias", 4, &base_bytes),
            ("StandardBias", 4, &std_bias_bytes),
            ("DaylightBias", 4, &dst_bias_bytes),
            ("StandardName", 1, std_name),
            ("DaylightName", 1, dst_name),
            ("StandardStart", 3, &STD_START),
            ("DaylightStart", 3, &DST_START),
            ("TimeZoneKeyName", 1, key_name),
            ("DynamicDaylightTimeDisabled", 4, &dyn_disabled),
        ],
    )
    .map_err(|_| "failed to populate TimeZoneInformation registry key")?;

    let verdict = (|| -> Result<(), &'static str> {
        let loaded = crate::executive::timezone::reload();
        if loaded != EXPECTED_BIAS_100NS {
            return Err("timezone::reload did not compute expected ActiveTimeBias");
        }
        // Check `KUSER_SHARED_DATA.TimeZoneBias` (`LowPart` + `High1Time` at 8-byte aligned offset).
        let kusd_slot = (SHARED_DATA as *const u8)
            .wrapping_add(SHARED_TIME_ZONE_BIAS)
            .cast::<i64>();
        // SAFETY: `SHARED_DATA` is permanently mapped; `SHARED_TIME_ZONE_BIAS` is 8-byte aligned.
        let kusd_bias = unsafe { kusd_slot.read_unaligned() };
        if kusd_bias != EXPECTED_BIAS_100NS {
            return Err("KUSER_SHARED_DATA.TimeZoneBias does not match ActiveTimeBias");
        }
        // Check `ExSystemTimeToLocalTime` and `ExLocalTimeToSystemTime`.
        let utc: i64 = 133_000_000_000_000_000;
        let mut local: i64 = 0;
        let mut back: i64 = 0;
        // SAFETY: local stack variables for Ex*Time conversion exports.
        unsafe {
            crate::executive::exports::ExSystemTimeToLocalTime(&raw const utc, &raw mut local);
            crate::executive::exports::ExLocalTimeToSystemTime(&raw const local, &raw mut back);
        }
        if local != utc - EXPECTED_BIAS_100NS || back != utc {
            return Err("ExSystemTimeToLocalTime/ExLocalTimeToSystemTime ignored bias");
        }
        // Check `SystemTimeOfDayInformation` (class 3).
        let mut tod = [0u8; 48];
        let mut ret = 0u32;
        // SAFETY: local 48-byte buffer and return length.
        let st_tod =
            unsafe { ZwQuerySystemInformation(3, tod.as_mut_ptr().cast(), 48, &raw mut ret) };
        if st_tod != STATUS_SUCCESS
            || i64::from_le_bytes(tod[16..24].try_into().unwrap()) != EXPECTED_BIAS_100NS
        {
            return Err("SystemTimeOfDayInformation reported wrong TimeZoneBias");
        }
        // Check `SystemTimeZoneInformation` (class 44, 172 bytes).
        let mut tz_static = [0u8; 172];
        // SAFETY: local 172-byte buffer and return length.
        let st_44 = unsafe {
            ZwQuerySystemInformation(44, tz_static.as_mut_ptr().cast(), 172, &raw mut ret)
        };
        if st_44 != STATUS_SUCCESS
            || ret != 172
            || i32::from_le_bytes(tz_static[0..4].try_into().unwrap()) != BASE_BIAS_MIN
            || &tz_static[4..12] != std_name
            || tz_static[68..84] != STD_START
            || i32::from_le_bytes(tz_static[84..88].try_into().unwrap()) != 0
            || &tz_static[88..96] != dst_name
            || tz_static[152..168] != DST_START
            || i32::from_le_bytes(tz_static[168..172].try_into().unwrap()) != DAYLIGHT_BIAS_MIN
        {
            return Err("SystemTimeZoneInformation (44) did not match registry values");
        }
        // Check `SystemDynamicTimeZoneInformation` (class 102, 432 bytes).
        let mut tz_dyn = [0u8; 432];
        // SAFETY: local 432-byte buffer and return length.
        let st_102 =
            unsafe { ZwQuerySystemInformation(102, tz_dyn.as_mut_ptr().cast(), 432, &raw mut ret) };
        if st_102 != STATUS_SUCCESS
            || ret != 432
            || tz_dyn[..172] != tz_static[..]
            || &tz_dyn[172..188] != key_name
            || tz_dyn[428] != 1
        {
            return Err("SystemDynamicTimeZoneInformation (102) did not match registry values");
        }
        Ok(())
    })();

    for name in [
        "ActiveTimeBias",
        "Bias",
        "StandardBias",
        "DaylightBias",
        "StandardName",
        "DaylightName",
        "StandardStart",
        "DaylightStart",
        "TimeZoneKeyName",
        "DynamicDaylightTimeDisabled",
    ] {
        crate::registry::delete_value(KEY, name);
    }
    let _ = crate::executive::timezone::reload();
    verdict
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
