//! WDK driver DDI exports extracted from `kernel/executive/wnf.rs`.

#![allow(non_snake_case)]

use super::super::wnf::*;
use crate::lib::executive::wnf;
use crate::memory::pool;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
};

/// `ExSubscribeWnfStateChange` (undocumented): subscribe to notifications for
/// a state name. Listed well-known/permanent states allocate a subscription
/// handle and succeed; unlisted states fail with `STATUS_OBJECT_NAME_NOT_FOUND`.
///
/// # Safety
/// `subscription` is writable; `state_name` points to a state name.
pub(crate) unsafe extern "C" fn ExSubscribeWnfStateChange(
    subscription: *mut *mut c_void,
    state_name: *const u64,
    _delivery_option: u32,
    _current_change_stamp: u32,
    _callback: *mut c_void,
    _callback_context: *mut c_void,
) -> NTSTATUS {
    if subscription.is_null() || state_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let name = unsafe { state_name.read_unaligned() };
    if !is_listed(name) {
        let digits = wnf::value_name(name);
        let digits = core::str::from_utf8(&digits).unwrap_or("?");
        kprintln!(
            "wnf: state {digits} asked for by ExSubscribeWnfStateChange: NK has no such state"
        );
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    let Ok(block) = pool::PoolBox::try_new(
        TAG_WNF,
        Subscription {
            magic: SUB_MAGIC,
            state_name: name,
        },
    ) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let raw = block.into_raw();
    // SAFETY: `subscription` checked non-null per caller contract.
    unsafe { subscription.write_unaligned(raw.cast()) };
    STATUS_SUCCESS
}

/// `ExUnsubscribeWnfStateChange` (undocumented): end a subscription returned
/// by [`ExSubscribeWnfStateChange`]. Null is a no-op; a non-null pointer that
/// is not a live subscription stops the system.
///
/// # Safety
/// `subscription` is null or a live handle returned by
/// [`ExSubscribeWnfStateChange`] that has not already been unsubscribed.
pub(crate) unsafe extern "C" fn ExUnsubscribeWnfStateChange(subscription: *mut c_void) {
    if subscription.is_null() {
        return;
    }
    if pool::info(subscription.addr()) != Some((size_of::<Subscription>(), TAG_WNF)) {
        crate::debug::bugcheck(format_args!(
            "ExUnsubscribeWnfStateChange: {subscription:p} is not a WNF subscription"
        ));
    }
    // SAFETY: validated live `PoolBox<Subscription>` owned exclusively by this unsubscribe.
    let mut sub = unsafe { pool::PoolBox::from_raw(subscription.cast::<Subscription>()) };
    if sub.magic != SUB_MAGIC {
        let _ = sub.into_raw();
        crate::debug::bugcheck(format_args!(
            "ExUnsubscribeWnfStateChange: {subscription:p} is not a WNF subscription"
        ));
    }
    sub.magic = 0;
    drop(sub);
}

/// `ExQueryWnfStateData` (undocumented): read the data of a subscribed WNF
/// state.
///
/// # Safety
/// `subscription` came from `ExSubscribeWnfStateChange`; optional out pointers
/// are writable.
pub(crate) unsafe extern "C" fn ExQueryWnfStateData(
    subscription: *mut c_void,
    change_stamp: *mut u32,
    _output_buffer: *mut c_void,
    output_buffer_size: *mut u32,
) -> NTSTATUS {
    if subscription.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if pool::info(subscription.addr()) != Some((size_of::<Subscription>(), TAG_WNF)) {
        crate::debug::bugcheck(format_args!(
            "ExQueryWnfStateData: {subscription:p} is not a WNF subscription"
        ));
    }
    if !change_stamp.is_null() {
        // SAFETY: caller guarantees non-null `change_stamp` is writable.
        unsafe { change_stamp.write_unaligned(0) };
    }
    if !output_buffer_size.is_null() {
        // SAFETY: caller guarantees non-null `output_buffer_size` is writable.
        unsafe { output_buffer_size.write_unaligned(0) };
    }
    STATUS_SUCCESS
}
