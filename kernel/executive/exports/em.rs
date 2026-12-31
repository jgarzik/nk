//! WDK driver DDI exports extracted from `kernel/executive/em.rs`.

#![allow(non_snake_case)]

use super::super::em::*;
use crate::lib::executive::em::{Callback, Entry};
use crate::memory::pool::PoolBox;
use crate::object::object::ObRef;
use core::ffi::c_void;
use nk_ntabi::em::{EM_CALLBACK_REGISTRATION, EM_ENTRY_REGISTRATION};
use nk_ntabi::ex::GUID;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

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

/// Read `rule` and write `state` at the DDI boundary around [`answer`].
///
/// # Safety
/// `rule` is null or points to a GUID; `state` is null or points to room for a `u32`.
unsafe fn answer_ddi(rule: *const GUID, state: *mut u32, complete: bool) -> NTSTATUS {
    let guid = (complete && !rule.is_null()).then(|| {
        // SAFETY: caller guarantees `rule` points to a readable `GUID` when `complete`.
        unsafe { rule.read_unaligned() }
    });
    let (status, new_state) = answer(guid, complete);
    if let Some(new_state) = new_state {
        // SAFETY: caller guarantees `state` points to writable `u32` storage when `complete`.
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
    unsafe { answer_ddi(rule, state, !rule.is_null() && !state.is_null()) }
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
    unsafe { answer_ddi(rule, state, complete) }
}
