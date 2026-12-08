//! Firmware environment variables, through UEFI's variable services:
//! `NtGetEnvironmentVariableEx`, `NtQueryEnvironmentVariableInfoEx`,
//! `HalEnumerateEnvironmentVariablesEx`, `HalSetEnvironmentVariableEx`.
//! `pshed.dll` keeps hardware error records there.
//!
//! Each is what the pinned kernel's HAL makes of the firmware service
//! (`nk_hal::variables` has the status mapping and the enumeration
//! buffer). The firmware is called as for a shutdown
//! (`hal::firmware_call`), with the caller's own buffers: firmware
//! runs in the kernel's address space. UEFI's runtime services are
//! not to be entered twice at once, so one lock is held across each
//! call; Windows keeps to the boot processor instead.
//!
//! On Windows the two `Nt` routines are kernel-mode-only (`STATUS_PRIVILEGE_NOT_HELD`
//! whenever `PreviousMode != KernelMode`), and NK follows that contract directly
//! (neither routine is exposed in the user-mode SSDT; callers are kernel drivers
//! such as `pshed.dll`).

#![allow(non_snake_case)]

use super::{EFI_RUNTIME, EfiGuid as Guid, GetNextVariableName, firmware_call, runtime_services};
use crate::executive::pushlock::PushLock;
use crate::syscall::capture;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_hal::variables::{self as rules, NAME_UNITS, Variables};
use nk_ntabi::interrupt::GROUP_AFFINITY;
use nk_ntabi::status::*;

/// Held across each call into the firmware's variable services at
/// `PASSIVE_LEVEL` (never a `DISPATCH_LEVEL` spinlock, since UEFI runtime
/// flash/NVRAM calls can take milliseconds and expect BSP passive execution).
static FIRMWARE: PushLock<()> =
    PushLock::ranked(crate::executive::pushlock::PassiveRank::Firmware, ());

/// Whether the machine has UEFI runtime services at all: without,
/// every routine here is `STATUS_NOT_IMPLEMENTED`, as on a machine
/// Windows did not start from UEFI.
fn has_firmware() -> bool {
    EFI_RUNTIME.try_get().copied().unwrap_or(0) != 0
}

/// Lock `FIRMWARE` (for `hal::power_off_or_halt` / `reset_or_halt` when called
/// below `DISPATCH_LEVEL` so `ResetSystem` cannot race an in-flight UEFI
/// variable call on another CPU).
pub(super) fn lock_firmware() -> crate::executive::pushlock::WriteGuard<'static, ()> {
    FIRMWARE.lock()
}

/// Call a variable service: one call at a time at `PASSIVE_LEVEL`, attached to
/// `PsInitialSystemProcess` (so preemption inside UEFI runtime code always
/// restores `SYSTEM_CR3` / `LOW_ROOT` instead of a user address space)
/// and pinned to the boot processor (CPU 0) with FPU/SIMD state preserved.
fn call<R>(service: impl FnOnce() -> R) -> R {
    struct BspAffinityGuard(Option<GROUP_AFFINITY>);

    impl Drop for BspAffinityGuard {
        fn drop(&mut self) {
            if let Some(prev) = self.0.take() {
                crate::kcore::thread::revert_to_user_group_affinity(prev);
            }
        }
    }

    crate::kcore::irql::expect_passive("UEFI runtime variable service");
    let one_at_a_time = FIRMWARE.lock();
    let pinned = if !crate::kcore::pcr::current_thread().is_null() {
        let bsp = GROUP_AFFINITY {
            Mask: 1,
            Group: 0,
            Reserved: [0; 3],
        };
        let (_, prev) = crate::kcore::thread::set_system_group_affinity(bsp);
        BspAffinityGuard(Some(prev))
    } else {
        BspAffinityGuard(None)
    };
    // Wrap `FIRMWARE` and BSP affinity in `drop_on_unwind` so `firmware_call`'s
    // `with_attached_process` (`seh::with_undo`) sees zero uncovered thread
    // guards and both release cleanly if an SEH exception unwinds.
    crate::kcore::seh::drop_on_unwind((pinned, one_at_a_time), |_| firmware_call(service))
}

/// The name at `name`, as the HAL passes it to firmware: copied, and
/// terminated. A name that does not fit the HAL's buffer reaches
/// firmware empty, as the pinned kernel's bounded copy leaves it.
///
/// # Safety
/// `name` points to 16-bit units that end with a zero.
unsafe fn name_of(name: *const u16) -> [u16; NAME_UNITS] {
    let mut copy = [0u16; NAME_UNITS];
    for (index, slot) in copy.iter_mut().enumerate() {
        let unit_ptr = name.wrapping_add(index);
        // SAFETY: `name` is a NUL-terminated UTF-16 string per `name_of`'s contract, and we stop at the first 0.
        let unit = unsafe { unit_ptr.read_unaligned() };
        if unit == 0 {
            return copy;
        }
        *slot = unit;
    }
    [0; NAME_UNITS]
}

/// `GetVariable`: the firmware's status as Windows', and the size and
/// attributes it left.
///
/// # Safety
/// `value` is writable for `size` bytes.
unsafe fn get(
    name: &[u16; NAME_UNITS],
    guid: &Guid,
    value: *mut c_void,
    mut size: usize,
) -> (u64, usize, Option<u32>) {
    let Some(get_var) = runtime_services().get_variable else {
        return (u64::MAX, size, None);
    };
    const UNWRITTEN: u32 = 0xDEAD_BEEF;
    let mut attributes = UNWRITTEN;
    // SAFETY: the firmware's own routine, of that signature; the
    // pointers are to locals and, per the contract, the caller's
    // buffer.
    let status = call(|| unsafe {
        get_var(
            name.as_ptr(),
            guid,
            &raw mut attributes,
            &raw mut size,
            value,
        )
    });
    (
        status,
        size,
        (attributes != UNWRITTEN).then_some(attributes),
    )
}

/// `SetVariable`.
///
/// # Safety
/// `value` is readable for `size` bytes.
unsafe fn set(
    name: &[u16; NAME_UNITS],
    guid: &Guid,
    attributes: u32,
    size: usize,
    value: *const c_void,
) -> NTSTATUS {
    let Some(set_var) = runtime_services().set_variable else {
        return STATUS_NOT_IMPLEMENTED;
    };
    // SAFETY: the firmware's own routine, of that signature; per the
    // contract for the value.
    rules::nt_status(call(|| unsafe {
        set_var(name.as_ptr(), guid, attributes, size, value)
    }))
}

/// `NtGetEnvironmentVariableEx`: read the firmware variable `name` of
/// vendor `vendor_guid` into `value`. `value_length` is the buffer's
/// size and is given the variable's (with `STATUS_BUFFER_TOO_SMALL`,
/// the size needed); `attributes`, if asked for, the variable's.
/// A variable that is not there is `STATUS_VARIABLE_NOT_FOUND`; every
/// other firmware status has the pinned kernel's translation.
///
/// When firmware does not say the attributes, they are written as
/// `0xDEADBEEF`, as the pinned kernel's `IoGetEnvironmentVariableEx`
/// leaves them.
///
/// # Safety
/// `name` is a terminated string; `vendor_guid` is readable;
/// `value_length` is readable and writable, and `value` writable for
/// as many bytes as it says; `attributes` is null or writable.
pub(crate) unsafe extern "C" fn NtGetEnvironmentVariableEx(
    name: *const u16,
    vendor_guid: *const Guid,
    value: *mut c_void,
    value_length: *mut u32,
    attributes: *mut u32,
) -> NTSTATUS {
    if !crate::kcore::thread::previous_mode().is_kernel() {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    if !has_firmware() {
        return STATUS_NOT_IMPLEMENTED;
    }
    // SAFETY: `name` is a NUL-terminated UTF-16 string per `NtGetEnvironmentVariableEx`'s contract.
    let name = unsafe { name_of(name) };
    // SAFETY: `vendor_guid` is readable per `NtGetEnvironmentVariableEx`'s contract.
    let guid = unsafe { vendor_guid.read_unaligned() };
    // SAFETY: `value_length` is readable per `NtGetEnvironmentVariableEx`'s contract.
    let room = unsafe { value_length.read_unaligned() } as usize;
    if room != 0 && value.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // Always pass a kernel-space buffer to firmware so UEFI runs against
    // non-paged kernel memory under `SYSTEM_CR3`.
    let mut kbuf: Vec<u8> = Vec::new();
    if room != 0 {
        if kbuf.try_reserve_exact(room).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        kbuf.resize(room, 0);
    }
    let dst = if room == 0 {
        core::ptr::null_mut()
    } else {
        kbuf.as_mut_ptr().cast()
    };
    // SAFETY: `kbuf` is a non-paged kernel buffer writable for `room` bytes (or null when `room == 0`).
    let (status, size, found) = unsafe { get(&name, &guid, dst, room) };
    if status == 0 && size != 0 {
        let to_copy = size.min(room);
        // SAFETY: `to_copy <= room` and `value` is writable for `room` bytes per `NtGetEnvironmentVariableEx`'s contract.
        unsafe { core::ptr::copy_nonoverlapping(kbuf.as_ptr(), value.cast(), to_copy) };
    }
    let size_u32 = u32::try_from(size).unwrap_or(u32::MAX);
    // SAFETY: `value_length` is writable per `NtGetEnvironmentVariableEx`'s contract.
    unsafe { value_length.write_unaligned(size_u32) };
    if !attributes.is_null() {
        // SAFETY: `attributes` is non-null and writable per `NtGetEnvironmentVariableEx`'s contract.
        unsafe { attributes.write_unaligned(found.unwrap_or(0xDEAD_BEEF)) };
    }
    if status == u64::MAX {
        return STATUS_NOT_IMPLEMENTED;
    }
    rules::nt_status(status)
}

/// `NtQuerySystemEnvironmentValueEx`: query a UEFI runtime firmware variable
/// (`wininit.exe`, `lsass.exe`, `svchost.exe`). Requires
/// `SeSystemEnvironmentPrivilege` for user-mode callers.
pub(crate) fn query_system_environment_value_ex(
    rq: &capture::Requestor<'_>,
    variable_name: capture::UserIn<'_, nk_ntabi::io::UNICODE_STRING>,
    vendor_guid: capture::UserIn<'_, Guid>,
    mut value: capture::UserOutBuf<'_>,
    value_length: capture::UserOut<'_, u32>,
    attributes: capture::UserOut<'_, u32>,
) -> NtResult {
    if rq.is_user()
        && !crate::security::access::has_privilege_id(
            nk_security::token::SE_SYSTEM_ENVIRONMENT_PRIVILEGE,
            rq,
        )
    {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
    }
    if variable_name.is_null() || vendor_guid.is_null() || value_length.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if !has_firmware() {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
    }
    let name_units = variable_name.capture_unicode_string()?;
    if name_units.is_empty() || name_units.len() >= NAME_UNITS {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let mut name = [0u16; NAME_UNITS];
    name[..name_units.len()].copy_from_slice(&name_units);
    let guid = vendor_guid.read()?;
    // Single-fetch initial length already captured by the thunk.
    let req_len = value.len_checked()?;
    if req_len > 65536 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let mut kbuf = crate::rt::try_zeroed_bytes(req_len)?;
    let dst = if value.is_null() || req_len == 0 {
        core::ptr::null_mut()
    } else {
        kbuf.as_mut_ptr().cast()
    };
    // SAFETY: `kbuf` is writable for `req_len` bytes in kernel memory.
    let (efi_status, size, found_attrs) = unsafe { get(&name, &guid, dst, req_len) };
    if efi_status == u64::MAX {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
    }
    let nt = rules::nt_status(efi_status);
    value_length.write(u32::try_from(size).unwrap_or(u32::MAX))?;
    if let Some(a) = found_attrs {
        attributes.write_opt(a)?;
    }
    if efi_status == 0 && size != 0 && !value.is_null() {
        let to_copy = size.min(req_len);
        value.copy_from_slice(&kbuf[..to_copy])?;
    }
    NtSuccess::from_status(nt)
}

/// `NtSetSystemEnvironmentValue`: legacy ARC firmware environment write
/// (`services.exe`). Requires `SeSystemEnvironmentPrivilege`; returns
/// `STATUS_NOT_SUPPORTED` on UEFI platforms.
pub(crate) fn set_system_environment_value(
    rq: &capture::Requestor<'_>,
    variable_name: capture::Unsupported,
    variable_value: capture::Unsupported,
) -> NtResult {
    variable_name.ignore("legacy ARC environment write is unsupported on UEFI");
    variable_value.ignore("legacy ARC environment write is unsupported on UEFI");
    if rq.is_user()
        && !crate::security::access::has_privilege_id(
            nk_security::token::SE_SYSTEM_ENVIRONMENT_PRIVILEGE,
            rq,
        )
    {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
    }
    Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
}

/// `NtQueryEnvironmentVariableInfoEx`: how much room the firmware has
/// for variables of the given attributes (`QueryVariableInfo`): in
/// all, left, and for one variable. The attributes must say
/// non-volatile (`STATUS_INVALID_PARAMETER`); Windows adds the two
/// access bits. Firmware older than UEFI 2.0 has no such service:
/// `STATUS_NOT_IMPLEMENTED`.
///
/// # Safety
/// The three pointers are writable.
pub(crate) unsafe extern "C" fn NtQueryEnvironmentVariableInfoEx(
    attributes: u32,
    maximum_storage: *mut u64,
    remaining_storage: *mut u64,
    maximum_variable_size: *mut u64,
) -> NTSTATUS {
    if !crate::kcore::thread::previous_mode().is_kernel() {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    if !has_firmware() {
        return STATUS_NOT_IMPLEMENTED;
    }
    if attributes & rules::VARIABLE_NON_VOLATILE == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(query_info) = runtime_services().query_variable_info else {
        return STATUS_NOT_IMPLEMENTED;
    };
    let attributes =
        attributes | rules::VARIABLE_BOOTSERVICE_ACCESS | rules::VARIABLE_RUNTIME_ACCESS;
    let mut k_max_storage = 0u64;
    let mut k_rem_storage = 0u64;
    let mut k_max_var = 0u64;
    // SAFETY: the firmware's own routine, of that signature; pointers are
    // kernel-stack locals so UEFI runs against non-paged kernel memory under `SYSTEM_CR3`.
    let st = rules::nt_status(call(|| unsafe {
        query_info(
            attributes,
            &raw mut k_max_storage,
            &raw mut k_rem_storage,
            &raw mut k_max_var,
        )
    }));
    if nk_ntabi::status::nt_success(st) {
        // SAFETY: `maximum_storage` is writable per `NtQueryEnvironmentVariableInfoEx`'s contract.
        unsafe { maximum_storage.write_unaligned(k_max_storage) };
        // SAFETY: `remaining_storage` is writable per `NtQueryEnvironmentVariableInfoEx`'s contract.
        unsafe { remaining_storage.write_unaligned(k_rem_storage) };
        // SAFETY: `maximum_variable_size` is writable per `NtQueryEnvironmentVariableInfoEx`'s contract.
        unsafe { maximum_variable_size.write_unaligned(k_max_var) };
    }
    st
}

/// The firmware, for an enumeration.
struct Firmware {
    next: GetNextVariableName,
}

impl Variables for Firmware {
    fn next(&mut self, name: &mut [u16; NAME_UNITS], guid: &mut Guid) -> (u64, usize) {
        let mut size = NAME_UNITS * 2;
        // SAFETY: the firmware's own routine, of that signature; the
        // name's buffer is as large as `size` says.
        let status = call(|| unsafe { (self.next)(&raw mut size, name.as_mut_ptr(), guid) });
        (status, size)
    }

    fn get(
        &mut self,
        name: &[u16; NAME_UNITS],
        guid: &Guid,
        value: &mut [u8],
    ) -> (u64, usize, Option<u32>) {
        let to = if value.is_empty() {
            core::ptr::null_mut()
        } else {
            value.as_mut_ptr().cast()
        };
        // SAFETY: the kernel's own buffer, of that length.
        unsafe { get(name, guid, to, value.len()) }
    }
}

/// `HalEnumerateEnvironmentVariablesEx`: every firmware variable, as
/// a list of `VARIABLE_NAME` (class 1) or `VARIABLE_NAME_AND_VALUE`
/// (class 2) in `buffer`, which must start at a multiple of four.
/// `buffer_length` is the buffer's size and is given the bytes used,
/// or with `STATUS_BUFFER_TOO_SMALL` the bytes needed. The layout and
/// the statuses are the pinned kernel's (`nk_hal::variables`).
///
/// The list is built in memory of the kernel's and copied out, so the
/// bytes between entries keep the caller's values, as on Windows.
/// Without memory for that copy the call fails with
/// `STATUS_INSUFFICIENT_RESOURCES`, which is NK's own.
///
/// # Safety
/// `buffer_length` is readable and writable, and `buffer` readable
/// and writable for as many bytes as it says.
pub(crate) unsafe extern "C" fn HalEnumerateEnvironmentVariablesEx(
    information_class: u32,
    buffer: *mut u8,
    buffer_length: *mut u32,
) -> NTSTATUS {
    let rt = runtime_services();
    let (Some(next), Some(_)) = (rt.get_next_variable_name, rt.get_variable) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    if !matches!(information_class, rules::CLASS_NAMES | rules::CLASS_VALUES)
        || !buffer.addr().is_multiple_of(4)
    {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `buffer_length` is readable per `HalEnumerateEnvironmentVariablesEx`'s contract.
    let length = unsafe { buffer_length.read_unaligned() } as usize;
    let mut copy: Vec<u8> = Vec::new();
    if copy.try_reserve_exact(length).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if length != 0 {
        copy.resize(length, 0);
        // SAFETY: `buffer` is readable for `length` bytes per `HalEnumerateEnvironmentVariablesEx`'s contract,
        // and `copy` is a distinct newly allocated kernel `Vec` of `length` bytes.
        unsafe { core::ptr::copy_nonoverlapping(buffer.cast_const(), copy.as_mut_ptr(), length) };
    }
    let (status, used) = rules::enumerate(&mut Firmware { next }, information_class, &mut copy);
    if length != 0 {
        // SAFETY: `buffer` is writable for `length` bytes per `HalEnumerateEnvironmentVariablesEx`'s contract,
        // and `copy` is a distinct kernel `Vec` of `length` bytes.
        unsafe { core::ptr::copy_nonoverlapping(copy.as_ptr(), buffer, length) };
    }
    // SAFETY: `buffer_length` is writable per `HalEnumerateEnvironmentVariablesEx`'s contract.
    unsafe { buffer_length.write_unaligned(used) };
    status
}

/// `HalSetEnvironmentVariableEx`: write the firmware variable `name`
/// of vendor `vendor_guid`, or with no value delete it. The attributes
/// must say non-volatile (`STATUS_INVALID_PARAMETER`); Windows adds
/// the two access bits. As the pinned kernel does it: unless the
/// value is to be appended, the variable is deleted first; then, if
/// there is a value, it is written, and the status is that write's.
/// With no value the status is the deletion's
/// (`STATUS_VARIABLE_NOT_FOUND` if there was none), or
/// `STATUS_INVALID_PARAMETER` if appending was asked for.
///
/// # Safety
/// `name` is a terminated string; `vendor_guid` is readable; `value`
/// is readable for `value_length` bytes.
pub(crate) unsafe extern "C" fn HalSetEnvironmentVariableEx(
    name: *const u16,
    vendor_guid: *const Guid,
    value: *const c_void,
    value_length: u32,
    attributes: u32,
) -> NTSTATUS {
    if !has_firmware() {
        return STATUS_NOT_IMPLEMENTED;
    }
    if attributes & rules::VARIABLE_NON_VOLATILE == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let attributes =
        attributes | rules::VARIABLE_BOOTSERVICE_ACCESS | rules::VARIABLE_RUNTIME_ACCESS;
    // SAFETY: `name` is a NUL-terminated UTF-16 string per `HalSetEnvironmentVariableEx`'s contract.
    let name = unsafe { name_of(name) };
    // SAFETY: `vendor_guid` is readable per `HalSetEnvironmentVariableEx`'s contract.
    let guid = unsafe { vendor_guid.read_unaligned() };
    let mut status = if attributes & rules::VARIABLE_APPEND_WRITE == 0 {
        // SAFETY: deleting passes zero length with a null pointer.
        unsafe { set(&name, &guid, 0, 0, core::ptr::null()) }
    } else {
        STATUS_INVALID_PARAMETER
    };
    if value_length != 0 {
        // SAFETY: `value` is readable for `value_length` bytes per `HalSetEnvironmentVariableEx`'s contract.
        status = unsafe { set(&name, &guid, attributes, value_length as usize, value) };
    }
    status
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// A variable of the test's own is written, read, found in both
    /// kinds of enumeration and deleted, through the four exports, on the
    /// machine's real firmware. Returns the calls made.
    pub(crate) fn test() -> Result<u32, &'static str> {
        static GUID: Guid = *b"NK-test-variable";
        const VALUE: [u8; 5] = [0x4E, 0x4B, 1, 2, 3];
        const ALL: u32 = 7;
        let name: Vec<u16> = "NkSelfTest".encode_utf16().chain([0]).collect();
        let read = |room: u32| {
            let mut value = [0xEEu8; 16];
            let (mut length, mut attributes) = (room, 0x5A5A);
            // SAFETY: locals that outlive the call; `room` is no more than
            // the buffer.
            let status = unsafe {
                NtGetEnvironmentVariableEx(
                    name.as_ptr(),
                    &raw const GUID,
                    value.as_mut_ptr().cast(),
                    &raw mut length,
                    &raw mut attributes,
                )
            };
            (status, length, attributes, value)
        };
        let write = |value: &[u8], attributes: u32| {
            // SAFETY: locals that outlive the call.
            unsafe {
                HalSetEnvironmentVariableEx(
                    name.as_ptr(),
                    &raw const GUID,
                    value.as_ptr().cast(),
                    u32::try_from(value.len()).unwrap_or(u32::MAX),
                    attributes,
                )
            }
        };
        // The list of class `class` in a buffer of `words` 32-bit words
        // (so aligned): the status, the length, and the list.
        let list = |class: u32, words: usize| -> Option<(NTSTATUS, u32, Vec<u32>)> {
            let mut buffer: Vec<u32> = Vec::new();
            buffer.try_reserve_exact(words).ok()?;
            buffer.resize(words, 0xEEEE_EEEE);
            let mut length = u32::try_from(words.checked_mul(4)?).ok()?;
            // SAFETY: a buffer of that many bytes, and a local.
            let status = unsafe {
                HalEnumerateEnvironmentVariablesEx(
                    class,
                    buffer.as_mut_ptr().cast(),
                    &raw mut length,
                )
            };
            Some((status, length, buffer))
        };
        // Where the test's variable is in a list: the offset of its entry.
        let find = |class: u32, list: &[u32]| -> Option<usize> {
            let bytes: Vec<u8> = list.iter().flat_map(|word| word.to_le_bytes()).collect();
            let header = if class == 1 { 0x14 } else { 0x20 };
            let wanted: Vec<u8> = name.iter().flat_map(|unit| unit.to_le_bytes()).collect();
            let mut at = 0;
            loop {
                let entry = bytes.get(at..)?;
                let next = u32::from_le_bytes(entry.get(..4)?.try_into().ok()?) as usize;
                if entry.get(header - 16..header)? == GUID
                    && entry.get(header..header + wanted.len())? == wanted
                {
                    return Some(at);
                }
                if next == 0 {
                    return None;
                }
                at += next;
            }
        };

        // What cannot be asked.
        let (mut total, mut left, mut one) = (0u64, 0u64, 0u64);
        let mut query_info = |attrs: u32| {
            // SAFETY: `total`, `left`, and `one` are writable local `u64`s.
            unsafe {
                NtQueryEnvironmentVariableInfoEx(attrs, &raw mut total, &raw mut left, &raw mut one)
            }
        };
        let info = query_info(1);
        let refused = query_info(6);
        if info != STATUS_SUCCESS || total == 0 || left > total || one == 0 {
            return Err("the firmware's room for variables was not reported");
        }
        if refused != STATUS_INVALID_PARAMETER || write(&VALUE, 6) != STATUS_INVALID_PARAMETER {
            return Err("a variable that is not non-volatile was not refused");
        }
        let mut misaligned = [0u32; 8];
        let mut length = 16u32;
        let enum_bad = |class: u32, ptr: *mut u8, len: &mut u32| {
            // SAFETY: `ptr` points into local `misaligned` (or deliberately unaligned by 1 byte,
            // rejected before dereference) and `len` is a writable local `u32`.
            unsafe { HalEnumerateEnvironmentVariablesEx(class, ptr, &raw mut *len) }
        };
        let base_ptr = misaligned.as_mut_ptr().cast::<u8>();
        let bad = [
            enum_bad(3, base_ptr, &mut length),
            enum_bad(0, base_ptr, &mut length),
            enum_bad(1, base_ptr.wrapping_add(1), &mut length),
        ];
        if bad != [STATUS_INVALID_PARAMETER; 3] || length != 16 {
            return Err("an enumeration of no known kind, or into a misaligned buffer, was made");
        }

        // Not there yet (a run that died may have left it: delete first).
        let _ = write(&[], 1);
        if read(16) != (STATUS_VARIABLE_NOT_FOUND, 16, 0xDEAD_BEEF, [0xEE; 16])
            || write(&[], 1) != STATUS_VARIABLE_NOT_FOUND
        {
            return Err("a variable that is not there was found, or deleted");
        }
        if write(&VALUE, 1) != STATUS_SUCCESS {
            return Err("a variable could not be written");
        }
        let verdict = (|| {
            let (status, length, attributes, value) = read(16);
            if (status, length, attributes) != (STATUS_SUCCESS, 5, ALL) || value[..5] != VALUE {
                return Err("a variable written was not read back with its attributes");
            }
            let (status, length, _, value) = read(2);
            if (status, length) != (STATUS_BUFFER_TOO_SMALL, 5) || value != [0xEE; 16] {
                return Err("a buffer too small for a variable was not told the size needed");
            }
            for class in [1, 2] {
                let (status, needed, _) = list(class, 0).ok_or("no memory")?;
                if status != STATUS_BUFFER_TOO_SMALL || needed == 0 {
                    return Err("an enumeration into no buffer did not say the size needed");
                }
                let words = (needed as usize).div_ceil(4) + 16;
                let (status, used, entries) = list(class, words).ok_or("no memory")?;
                if status != STATUS_SUCCESS || used != needed {
                    return Err("an enumeration did not fill a buffer of the size it asked for");
                }
                let at = find(class, &entries).ok_or("the variable written is not in the list")?;
                if class == 2 {
                    let entry = &entries[at / 4..];
                    let (offset, length, attributes) = (entry[1] as usize, entry[2], entry[3]);
                    let bytes: Vec<u8> = entry.iter().flat_map(|word| word.to_le_bytes()).collect();
                    if (length, attributes) != (5, ALL)
                        || bytes.get(offset..offset + 5) != Some(&VALUE)
                    {
                        return Err("the list does not hold the variable's value and attributes");
                    }
                }
                // One byte short: the size again, and not our business
                // what fitted.
                let (status, again, _) =
                    list(class, (needed as usize - 1) / 4).ok_or("no memory")?;
                if status != STATUS_BUFFER_TOO_SMALL || again != needed {
                    return Err("a buffer too small for the list was not told the size needed");
                }
            }
            // Written again, it is replaced.
            if write(&[9], 1) != STATUS_SUCCESS || read(16).1 != 1 {
                return Err("a variable written again was not replaced");
            }
            Ok(())
        })();
        let deleted = write(&[], 1);
        verdict?;
        if deleted != STATUS_SUCCESS || read(16).0 != STATUS_VARIABLE_NOT_FOUND {
            return Err("a variable was not deleted");
        }
        let (status, _, entries) = list(1, 4096).ok_or("no memory")?;
        if nt_success(status) && find(1, &entries).is_some() {
            return Err("a deleted variable is still in the list");
        }
        Ok(24)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
