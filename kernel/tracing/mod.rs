//! Kernel ETW provider registration (`Etw*`), WMI trace query helpers
//! (`WmiQueryTraceInformation`, `WmiTraceMessage*`), and user-mode ETW trace
//! sessions/real-time delivery (`trace`).
//!
//! Kernel-mode provider registrations live in the lock-free `PROVIDERS` table
//! (`crate::lib::tracing::provider`), while user-mode trace sessions, provider
//! registrations, notifications, and real-time event buffers live in `trace`.
//! See `doc/design/tracing.md`.

#![deny(unsafe_code)]

#[allow(unsafe_code)]
pub(crate) mod exports;
pub(crate) mod syscalls;
#[allow(unsafe_code)]
pub(crate) mod trace;

use crate::lib::tracing::activity;
use crate::lib::tracing::provider::{Kind, Registrations};
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ntabi::etw::{GUID, REGHANDLE};
use nk_ntabi::status::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_NO_MEMORY, STATUS_SUCCESS,
};

/// How many providers can be registered at once.
const MAX_PROVIDERS: usize = 1024;

/// The registered providers. Lock-free: a provider writes at any IRQL.
pub(super) static PROVIDERS: Registrations<MAX_PROVIDERS> = Registrations::new();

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
pub(super) const EVENT_TRACING_FATAL_ERROR: u32 = 0x11D;
pub(super) const BAD_REGISTRATION: usize = 4;

/// Shared kernel-provider registration logic in Windows' order: check the
/// security auditing GUID, then `orphan_context`, then allocate a lock-free
/// registration handle. Returns `(status, handle_to_write)` (`0` on failure).
pub(super) fn register(kind: Kind, provider: GUID, orphan_context: bool) -> (NTSTATUS, REGHANDLE) {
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

pub(super) fn check_write_handle(handle: REGHANDLE) -> NTSTATUS {
    if PROVIDERS.is_registered(handle) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_HANDLE
    }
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
