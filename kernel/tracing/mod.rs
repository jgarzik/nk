//! Kernel ETW provider registration (`Etw*`), WMI trace query helpers
//! (`WmiQueryTraceInformation`, `WmiTraceMessage*`), and user-mode ETW trace
//! sessions/real-time delivery (`trace`).
//!
//! Kernel-mode provider registrations live in the lock-free `PROVIDERS` table
//! (`nk_tracing::provider`), while user-mode trace sessions, provider
//! registrations, notifications, and real-time event buffers live in `trace`.
//! See `doc/design/tracing.md`.

#![allow(non_snake_case)]

pub(crate) mod syscalls;
pub(crate) mod trace;

use crate::kcore::bugcheck;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ntabi::etw::{
    ETW_CLASSIC_CALLBACK, ETW_ENABLE_CALLBACK, EVENT_DATA_DESCRIPTOR, EVENT_DESCRIPTOR,
    EVENT_PROVIDER_SET_TRAITS, EVENT_PROVIDER_USE_DESCRIPTOR_TYPE, GUID, REGHANDLE,
};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;
use nk_tracing::activity;
use nk_tracing::logger::{self, Input, Output, Query};
use nk_tracing::provider::{Kind, Registrations, TraitsError};
use nk_tracing::traits;

/// How many providers can be registered at once.
const MAX_PROVIDERS: usize = 1024;

/// The registered providers. Lock-free: a provider writes at any IRQL.
static PROVIDERS: Registrations<MAX_PROVIDERS> = Registrations::new();

#[cfg(feature = "selftest")]
/// How many providers are registered: what a driver leaks if it is
/// unloaded without unregistering.
pub(crate) fn registered() -> usize {
    PROVIDERS.count()
}

/// The provider of security auditing events
/// (Microsoft-Windows-Security-Auditing), which only the kernel itself
/// may register.
const SECURITY_PROVIDER: GUID = GUID {
    Data1: 0x5484_9625,
    Data2: 0x5478,
    Data3: 0x4994,
    Data4: [0xA5, 0xBA, 0x3E, 0x3B, 0x03, 0x28, 0xC3, 0x0D],
};

/// `EVENT_TRACING_FATAL_ERROR`, and its first parameter when a
/// registration handle is not one.
const EVENT_TRACING_FATAL_ERROR: u32 = 0x11D;
const BAD_REGISTRATION: usize = 4;

/// [`EtwRegister`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-etwregister):
/// register a provider. The callback is kept by nobody: no session
/// exists to enable the provider, so it is never called.
///
/// Refused as Windows refuses: the security auditing provider
/// (`STATUS_ACCESS_DENIED`), a context without a callback
/// (`STATUS_INVALID_PARAMETER`), and no room for another registration
/// (`STATUS_NO_MEMORY`).
///
/// # Safety
/// `provider` is null or points to a readable GUID; `handle` is null or writable.
pub(crate) unsafe extern "C" fn EtwRegister(
    provider: *const GUID,
    callback: Option<ETW_ENABLE_CALLBACK>,
    context: *mut c_void,
    handle: *mut REGHANDLE,
) -> NTSTATUS {
    if provider.is_null() || handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `provider` is non-null and readable per caller contract.
    let provider_guid = unsafe { provider.read_unaligned() };
    let orphan_context = callback.is_none() && !context.is_null();
    let (status, reg_handle) = register(Kind::Manifest, provider_guid, orphan_context);
    // SAFETY: `handle` is non-null and writable per caller contract; zeroed on failure.
    unsafe { handle.write_unaligned(reg_handle) };
    status
}

/// Shared kernel-provider registration logic in Windows' order: check the
/// security auditing GUID, then `orphan_context`, then allocate a lock-free
/// registration handle. Returns `(status, handle_to_write)` (`0` on failure).
fn register(kind: Kind, provider: GUID, orphan_context: bool) -> (NTSTATUS, REGHANDLE) {
    if provider == SECURITY_PROVIDER {
        return (STATUS_ACCESS_DENIED, 0);
    }
    if orphan_context {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    match PROVIDERS.register(kind) {
        Some(registration) => (STATUS_SUCCESS, registration),
        None => (STATUS_NO_MEMORY, 0),
    }
}

/// `EtwRegisterClassicProvider`: register a provider of the older kind,
/// which WPP tracing uses. Microsoft's headers do not declare it; a
/// driver finds it by name (`MmGetSystemRoutineAddress`) and falls back
/// to registering with WMI where it is absent, as before Windows 7.
///
/// A classic provider must have a callback (`STATUS_INVALID_PARAMETER`,
/// the handle not written). It is called when a session enables the
/// provider, with that session's handle, so here never. `kind` is not
/// looked at, as on Windows. The registration ends with
/// `EtwUnregister`.
///
/// # Safety
/// `provider` is null or points to a readable GUID; `handle` is null or writable.
pub(crate) unsafe extern "C" fn EtwRegisterClassicProvider(
    provider: *const GUID,
    _kind: u32,
    callback: Option<ETW_CLASSIC_CALLBACK>,
    _context: *mut c_void,
    handle: *mut REGHANDLE,
) -> NTSTATUS {
    if callback.is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    if provider.is_null() || handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `provider` is non-null and readable per caller contract.
    let provider_guid = unsafe { provider.read_unaligned() };
    let (status, reg_handle) = register(Kind::Classic, provider_guid, false);
    // SAFETY: `handle` is non-null and writable per caller contract; zeroed on failure.
    unsafe { handle.write_unaligned(reg_handle) };
    status
}

/// [`EtwUnregister`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-etwunregister).
/// A handle of zero is `STATUS_INVALID_HANDLE`. Any other that names no
/// registration (one unregistered already, say) stops the system with
/// `EVENT_TRACING_FATAL_ERROR`, the bugcheck Windows has for a
/// registration handle that is not one; on Windows such a handle points
/// into freed memory and what happens is anything.
pub(crate) extern "C" fn EtwUnregister(handle: REGHANDLE) -> NTSTATUS {
    if handle == 0 {
        return STATUS_INVALID_HANDLE;
    }
    if !PROVIDERS.unregister(handle) {
        bugcheck::stop(
            EVENT_TRACING_FATAL_ERROR,
            [
                BAD_REGISTRATION,
                usize::try_from(handle).unwrap_or(usize::MAX),
                1,
                0,
            ],
        );
    }
    STATUS_SUCCESS
}

/// [`EtwSetInformation`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-etwsetinformation).
/// The checks and their order are Windows': the handle, the class
/// (kernel mode may set traits and the descriptor type; any other is
/// `STATUS_INVALID_DEVICE_REQUEST`), the length, that the provider is
/// not a classic one (`STATUS_INVALID_PARAMETER`), that traits are set
/// once (`STATUS_UNSUCCESSFUL`), the blob (`STATUS_FILE_CORRUPT_ERROR`).
/// A handle that is not zero and names no registration is
/// `STATUS_INVALID_HANDLE`.
///
/// Nothing reads what is set: the traits would go into events, and the
/// descriptor type says how a session is to read them.
///
/// # Safety
/// `information` is null or readable for `length` bytes.
pub(crate) unsafe extern "C" fn EtwSetInformation(
    handle: REGHANDLE,
    class: u32,
    information: *const c_void,
    length: u32,
) -> NTSTATUS {
    if handle == 0 {
        return STATUS_INVALID_HANDLE;
    }
    let length = length as usize;
    match class {
        EVENT_PROVIDER_SET_TRAITS => {
            if information.is_null() || !(traits::SHORTEST..=traits::LONGEST).contains(&length) {
                return STATUS_INVALID_PARAMETER;
            }
            match PROVIDERS.state(handle) {
                None => return STATUS_INVALID_HANDLE,
                Some(state) if state.kind == Kind::Classic => return STATUS_INVALID_PARAMETER,
                Some(state) if state.traits => return STATUS_UNSUCCESSFUL,
                Some(_) => {}
            }
            // The rules run on a copy: the blob is the driver's memory.
            // SAFETY: per the contract, `information` holds `length` readable bytes.
            let Some(view) = (unsafe {
                crate::foreign::ForeignSlice::from_raw(information.cast::<u8>(), length)
            }) else {
                return STATUS_INVALID_PARAMETER;
            };
            let Some(blob) = view.try_to_vec() else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            if !traits::well_formed(&blob) {
                return STATUS_FILE_CORRUPT_ERROR;
            }
            match PROVIDERS.set_traits(handle) {
                Ok(()) => STATUS_SUCCESS,
                Err(TraitsError::AlreadySet) => STATUS_UNSUCCESSFUL,
                Err(TraitsError::NotRegistered) => STATUS_INVALID_HANDLE,
            }
        }
        EVENT_PROVIDER_USE_DESCRIPTOR_TYPE => {
            if information.is_null() || length != 1 {
                return STATUS_INVALID_PARAMETER;
            }
            if !PROVIDERS.is_registered(handle) {
                return STATUS_INVALID_HANDLE;
            }
            // SAFETY: per the contract, one readable byte.
            match unsafe { information.cast::<u8>().read() } {
                0 | 1 => STATUS_SUCCESS,
                _ => STATUS_INVALID_PARAMETER,
            }
        }
        _ => STATUS_INVALID_DEVICE_REQUEST,
    }
}

/// [`EtwWriteTransfer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-etwwritetransfer):
/// write an event. No session has the provider enabled, so the event
/// goes nowhere and the answer is success, as Windows gives it without
/// looking at the event. A handle that names no registration is
/// `STATUS_INVALID_HANDLE`. Callable at any IRQL.
pub(crate) extern "C" fn EtwWriteTransfer(
    handle: REGHANDLE,
    _descriptor: *const EVENT_DESCRIPTOR,
    _activity: *const GUID,
    _related_activity: *const GUID,
    _data_count: u32,
    _data: *const EVENT_DATA_DESCRIPTOR,
) -> NTSTATUS {
    check_write_handle(handle)
}

/// [`WmiTraceMessage`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-wmitracemessage):
/// write a WPP message to the session `logger` names. There is no
/// session, whatever number the handle carries, so the answer is the
/// one Windows gives for a session that does not exist, which it gives
/// before it looks at anything else: `STATUS_INVALID_HANDLE`.
///
/// The routine takes a variable number of arguments, pairs of pointer
/// and length ended by a null pointer. None is read, and the fixed
/// ones arrive as they do for any function, so no entry stub is
/// needed.
pub(crate) extern "C" fn WmiTraceMessage(
    _logger: u64,
    _flags: u32,
    _guid: *const GUID,
    _number: u16,
) -> NTSTATUS {
    STATUS_INVALID_HANDLE
}

/// [`WmiTraceMessageVa`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-wmitracemessageva):
/// `WmiTraceMessage` with its pairs in a `va_list`. No session exists,
/// so the answer is the same, and nothing is read:
/// `STATUS_INVALID_HANDLE`.
pub(crate) extern "C" fn WmiTraceMessageVa(
    _logger: u64,
    _flags: u32,
    _guid: *const GUID,
    _number: u16,
    _arguments: *const u64,
) -> NTSTATUS {
    STATUS_INVALID_HANDLE
}

fn check_write_handle(handle: REGHANDLE) -> NTSTATUS {
    if PROVIDERS.is_registered(handle) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_HANDLE
    }
}

/// [`EtwWrite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-etwwrite):
/// write an event: `EtwWriteTransfer` with no related activity.
pub(crate) extern "C" fn EtwWrite(
    handle: REGHANDLE,
    _descriptor: *const EVENT_DESCRIPTOR,
    _activity: *const GUID,
    _data_count: u32,
    _data: *const EVENT_DATA_DESCRIPTOR,
) -> NTSTATUS {
    check_write_handle(handle)
}

/// [`EtwWriteEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-etwwriteex):
/// write an event with a session filter and flags (`iorate.sys`,
/// `rdyboost.sys`, `mssecflt.sys`). As [`EtwWriteTransfer`]: no session
/// has the provider enabled, so the event goes nowhere and a registered
/// handle gets success; any other is `STATUS_INVALID_HANDLE`.
#[allow(clippy::too_many_arguments)]
pub(crate) extern "C" fn EtwWriteEx(
    handle: REGHANDLE,
    _descriptor: *const EVENT_DESCRIPTOR,
    _filter: u64,
    _flags: u32,
    _activity: *const GUID,
    _related_activity: *const GUID,
    _data_count: u32,
    _data: *const EVENT_DATA_DESCRIPTOR,
) -> NTSTATUS {
    check_write_handle(handle)
}

/// [`EtwEventEnabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-etweventenabled):
/// whether a session would take the event. No session has any
/// provider enabled: false, which is also Windows' answer for no
/// handle.
pub(crate) extern "C" fn EtwEventEnabled(
    _handle: REGHANDLE,
    _descriptor: *const EVENT_DESCRIPTOR,
) -> u8 {
    0
}

/// [`EtwProviderEnabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-etwproviderenabled):
/// whether any session has enabled this provider at `level`/`keyword`.
pub(crate) extern "C" fn EtwProviderEnabled(_handle: REGHANDLE, _level: u8, _keyword: u64) -> u8 {
    0
}

/// The count of the last activity id made.
// ATOMIC(stat): monotonic ETW activity ID counter
static ACTIVITY_COUNT: AtomicU64 = AtomicU64::new(0);

/// Generate a fresh boot-unique ETW activity ID.
pub(crate) fn create_activity_id() -> GUID {
    let count = ACTIVITY_COUNT
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    activity::create(crate::kcore::time::boot_time(), count)
}

/// [`EtwActivityIdControl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-etwactivityidcontrol):
/// read, set or make an activity id. Making one
/// (`EVENT_ACTIVITY_CTRL_CREATE_ID`) is real: the id is this boot's
/// base and a count no other id has. The other codes work on the
/// calling kernel thread's TEB activity slot, which system threads lack
/// (`STATUS_NOT_SUPPORTED`, as on Windows).
///
/// # Safety
/// `activity_id` is null or points to writable room for a GUID.
#[deprecated(note = "NT export shim; interior code must call `tracing::create_activity_id`")]
pub(crate) unsafe extern "C" fn EtwActivityIdControl(
    code: u32,
    activity_id: *mut GUID,
) -> NTSTATUS {
    if code != activity::CREATE_ID {
        return activity::without_teb(code);
    }
    if activity_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let id = create_activity_id();
    // SAFETY: `activity_id` is non-null and writable per caller contract.
    unsafe { activity_id.write_unaligned(id) };
    STATUS_SUCCESS
}

/// [`WmiQueryTraceInformation`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-wmiquerytraceinformation):
/// what a provider asks about the session that enabled it. With no
/// kernel session, the classes that only take a session's handle apart answer
/// as ever, and the rest find nothing (`nk_tracing::logger`).
///
/// # Safety
/// `information` is null or writable for `length` bytes, `required` is
/// null or writable, and `buffer` is null or what the class reads: a
/// `WNODE_HEADER`, a session's number, or a counted string.
pub(crate) unsafe extern "C" fn WmiQueryTraceInformation(
    class: u32,
    information: *mut c_void,
    length: u32,
    required: *mut u32,
    buffer: *mut c_void,
) -> NTSTATUS {
    const HISTORICAL_CONTEXT: usize =
        core::mem::offset_of!(nk_ntabi::etw::WNODE_HEADER, HistoricalContext);
    let read = (!buffer.is_null()).then(|| match logger::input_for(class, length) {
        Input::Nothing | Input::Presence => 0,
        // SAFETY: `length` passed the class check and `buffer` holds a readable `u32` logger ID.
        Input::LoggerId => u64::from(unsafe { buffer.cast::<u32>().read_unaligned() }),
        Input::HistoricalContext => {
            let ptr = buffer
                .cast::<u8>()
                .wrapping_add(HISTORICAL_CONTEXT)
                .cast::<u64>();
            // SAFETY: `length` passed the class check and `buffer` is a readable `WNODE_HEADER`.
            unsafe { ptr.read_unaligned() }
        }
        Input::Name => {
            // SAFETY: `length` passed the class check and `buffer` is a readable `UNICODE_STRING`.
            let us = unsafe { buffer.cast::<UNICODE_STRING>().read_unaligned() };
            u64::from(!us.Buffer.is_null() && us.Length != 0)
        }
    });
    let answer = logger::query(&Query {
        class,
        length,
        has_information: !information.is_null(),
        has_required: !required.is_null(),
        buffer: read,
    });
    if !required.is_null() {
        // SAFETY: per the contract, `required` is writable.
        unsafe { required.write_unaligned(answer.required) };
    }
    if !information.is_null() {
        match answer.output {
            Output::Nothing => {}
            // SAFETY: per the contract; `answer.output` passed the class length check.
            Output::U32(value) => unsafe { information.cast::<u32>().write_unaligned(value) },
            // SAFETY: per the contract; `answer.output` passed the class length check.
            Output::U64(value) => unsafe { information.cast::<u64>().write_unaligned(value) },
        }
    }
    answer.status
}
