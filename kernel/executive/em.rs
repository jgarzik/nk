//! The errata manager: rules about the machine's flaws, which drivers
//! supply facts for (providers) and ask about (clients).
//!
//! Windows reads its database from an errata file at boot. NK reads
//! none and applies no errata (`nk_executive::em`): the entry types and
//! callbacks of its database are those providers register, and every
//! rule a client asks about is reported as defined and not applying,
//! which is what Windows says of a rule whose conditions do not hold on
//! the machine. Each rule asked about is logged once. With no rule to
//! evaluate, nothing calls a provider's callbacks.

#![allow(non_snake_case)]

use crate::kcore::{Rank, SpinLock};
use crate::memory::pool::PoolBox;
use crate::object::object::ObRef;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_executive::em::{self, Callback, Database, Entry};
use nk_ntabi::em::{EM_CALLBACK_REGISTRATION, EM_ENTRY_REGISTRATION};
use nk_ntabi::ex::GUID;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

/// Windows' pool tag for a provider.
const TAG: u32 = u32::from_le_bytes(*b"EMpr");

static DATABASE: SpinLock<Database> = SpinLock::new(Rank::TableLeaf, Database::new());

/// A registered provider: what its handle points to. It holds a
/// reference to the provider's driver object.
struct Provider {
    registration: u64,
    _driver: ObRef<nk_ntabi::io::DRIVER_OBJECT>,
}

/// A vector with room for `count` items, or none for want of memory.
fn room<T>(count: u32) -> Option<Vec<T>> {
    let mut items = Vec::new();
    items.try_reserve_exact(count as usize).ok()?;
    Some(items)
}

/// `EmProviderRegister` (undocumented): register a driver as a provider
/// of `entry_count` kinds of entry and `callback_count` callbacks, for
/// a handle. The driver object is referenced until
/// `EmProviderDeregister`.
///
/// | Refusal | Status |
/// | --- | --- |
/// | no driver object, no place for the handle, a count without its array, an entry type or callback without a GUID, a callback without a routine | `STATUS_INVALID_PARAMETER` |
/// | a callback another routine is registered for | `STATUS_OBJECT_NAME_COLLISION` |
/// | no memory | `STATUS_INSUFFICIENT_RESOURCES` |
///
/// # Safety
/// `entries` and `callbacks` are null or point to as many registrations
/// as their counts say, each GUID pointer in them null or valid;
/// `handle` is null or points to room for a pointer; `driver` is null
/// or a driver object the caller holds.
pub(crate) unsafe extern "C" fn EmProviderRegister(
    driver: *mut nk_ntabi::io::DRIVER_OBJECT,
    entries: *const EM_ENTRY_REGISTRATION,
    entry_count: u32,
    callbacks: *const EM_CALLBACK_REGISTRATION,
    callback_count: u32,
    handle: *mut *mut c_void,
) -> NTSTATUS {
    if driver.is_null()
        || handle.is_null()
        || (entry_count != 0 && entries.is_null())
        || (callback_count != 0 && callbacks.is_null())
    {
        return STATUS_INVALID_PARAMETER;
    }
    let (Some(mut wanted_entries), Some(mut wanted_callbacks)) =
        (room::<Entry>(entry_count), room::<Callback>(callback_count))
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // Copies: the arrays and the GUIDs are the driver's memory.
    for i in 0..entry_count as usize {
        let slot = entries.wrapping_add(i);
        // SAFETY: caller guarantees `entries` holds `entry_count` readable entries.
        let entry = unsafe { slot.read_unaligned() };
        let guid = (!entry.EntryGuid.is_null()).then(|| {
            // SAFETY: caller guarantees non-null `EntryGuid` points to a readable `GUID`.
            unsafe { entry.EntryGuid.read_unaligned() }
        });
        wanted_entries.push(Entry {
            guid,
            lazy_callback: entry.LazyEntryCallback.addr(),
            lazy_context: entry.LazyCallbackContext.addr(),
        });
    }
    for i in 0..callback_count as usize {
        let slot = callbacks.wrapping_add(i);
        // SAFETY: caller guarantees `callbacks` holds `callback_count` readable callbacks.
        let callback = unsafe { slot.read_unaligned() };
        let guid = (!callback.CallbackGuid.is_null()).then(|| {
            // SAFETY: caller guarantees non-null `CallbackGuid` points to a readable `GUID`.
            unsafe { callback.CallbackGuid.read_unaligned() }
        });
        wanted_callbacks.push(Callback {
            guid,
            function: callback.CallbackFunction.addr(),
            context: callback.Context.addr(),
        });
    }
    // SAFETY: caller holds a live reference to `driver`.
    let driver_ref = unsafe { ObRef::new_typed(driver) };
    let Ok(mut provider) = PoolBox::try_new(
        TAG,
        Provider {
            registration: 0,
            _driver: driver_ref,
        },
    ) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let registered = DATABASE.lock().register(&wanted_entries, &wanted_callbacks);
    match registered {
        Ok(registration) => {
            provider.registration = registration;
            let raw = provider.into_raw();
            // SAFETY: caller guarantees non-null `handle` is writable.
            unsafe { handle.write_unaligned(raw.cast()) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `EmProviderDeregister` (undocumented): take back a registration.
/// Nothing happens for no handle.
///
/// # Safety
/// `handle` is null or what `EmProviderRegister` gave, not yet
/// deregistered.
pub(crate) unsafe extern "C" fn EmProviderDeregister(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    // SAFETY: caller guarantees `handle` came from `PoolBox::into_raw` in `EmProviderRegister`.
    let provider = unsafe { PoolBox::from_raw(handle.cast::<Provider>()) };
    DATABASE.lock().deregister(provider.registration);
    drop(provider);
}

/// Answer a client's question about `rule`, into `state`.
///
/// # Safety
/// `rule` is null or points to a GUID; `state` is null or points to
/// room for a `u32`.
unsafe fn answer(rule: *const GUID, state: *mut u32, complete: bool) -> NTSTATUS {
    let (status, new_state) = em::rule(complete);
    if let Some(new_state) = new_state {
        // SAFETY: a complete question has both.
        let rule = unsafe { rule.read_unaligned() };
        if DATABASE.lock().first_asked(&rule) {
            kprintln!(
                "em: rule {{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}} asked for: NK has no errata database, so it does not apply",
                rule.Data1,
                rule.Data2,
                rule.Data3,
                rule.Data4[0],
                rule.Data4[1],
                rule.Data4[2],
                rule.Data4[3],
                rule.Data4[4],
                rule.Data4[5],
                rule.Data4[6],
                rule.Data4[7]
            );
        }
        // SAFETY: as above.
        unsafe { state.write_unaligned(new_state) };
    }
    status
}

/// `EmClientQueryRuleState` (undocumented): the state of the rule
/// `rule`. Every rule is defined and does not apply: `STATUS_SUCCESS`,
/// the state false. Without a rule or a place for the state,
/// `STATUS_INVALID_PARAMETER`.
///
/// # Safety
/// `rule` is null or points to a GUID; `state` is null or points to
/// room for a `u32`.
pub(crate) unsafe extern "C" fn EmClientQueryRuleState(
    rule: *const GUID,
    state: *mut u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { answer(rule, state, !rule.is_null() && !state.is_null()) }
}

/// `EmClientRuleEvaluate` (undocumented): decide the rule `rule` from
/// `count` entries the client supplies. Every rule is defined and does
/// not apply, whatever the entries: `STATUS_SUCCESS`, the state false.
/// Windows also refuses a count that is not the rule's; NK knows no
/// rule's count. Without a rule, entries or a place for the state,
/// `STATUS_INVALID_PARAMETER`.
///
/// # Safety
/// `rule` is null or points to a GUID; `state` is null or points to
/// room for a `u32`.
pub(crate) unsafe extern "C" fn EmClientRuleEvaluate(
    rule: *const GUID,
    entries: *const c_void,
    count: u32,
    state: *mut u32,
) -> NTSTATUS {
    let complete = !rule.is_null() && !entries.is_null() && !state.is_null() && count != 0;
    // SAFETY: per the contract.
    unsafe { answer(rule, state, complete) }
}

#[cfg(feature = "selftest")]
/// For the self-tests: the routine registered for a callback, and how
/// many providers supply an entry type.
pub(crate) fn registered(callback: &GUID, entry: &GUID) -> (Option<usize>, usize) {
    let database = DATABASE.lock();
    (
        database.callback(callback).map(|(function, _)| function),
        database.suppliers(entry),
    )
}
