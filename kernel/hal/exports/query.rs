//! WDK driver DDI exports extracted from `kernel/hal/query.rs`.

#![allow(non_snake_case)]

use super::super::platform;
use crate::arch::InterruptVectors;
use crate::kcore::smp;
use crate::lib::hal::interrupt::message_routable_in_group;
use nk_ntabi::interrupt::{
    HAL_MESSAGE_KIND_MESSAGE, HAL_MESSAGE_ROUTING, HAL_MESSAGE_ROUTING_REQUEST,
    HAL_ROUTING_MESSAGE, HAL_ROUTING_REQUEST,
};
use nk_ntabi::ke::KIRQL;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_UNSUCCESSFUL};

/// `HalGetProcessorIdByNtNumber`: the identifier the interrupt
/// controllers know the processor at index `number` by, which is its
/// local APIC's on x86-64 and its `MPIDR` affinity on arm64 (the
/// identifiers of `hal::platform`). `STATUS_INVALID_PARAMETER` for an
/// index that is no processor's.
///
/// The identifier Windows hands out is 32 bits. An arm64 affinity that
/// does not fit (one with a fourth level) stops the system: how Windows
/// names such a processor here is not known to NK.
///
/// # Safety
/// `id` is writable.
pub(crate) unsafe extern "C" fn HalGetProcessorIdByNtNumber(number: u32, id: *mut u32) -> NTSTATUS {
    let Some(cpu) = platform::get().cpus().get(number as usize) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(short) = u32::try_from(cpu.hw_id) else {
        crate::debug::bugcheck(format_args!(
            "HalGetProcessorIdByNtNumber: processor {number}'s identifier {:#x} is over 32 bits",
            cpu.hw_id
        ));
    };
    // SAFETY: per the contract.
    unsafe { id.write_unaligned(short) };
    STATUS_SUCCESS
}

/// `HalConvertDeviceIdtToIrql`: the IRQL a device's interrupt on
/// `vector` runs at (`vector >> 4` on x86-64 per APIC priority class;
/// interrupt-ID mapping on arm64; driver-observed contract, see `doc/BUGS.md`).
pub(crate) extern "C" fn HalConvertDeviceIdtToIrql(vector: u32) -> KIRQL {
    InterruptVectors::device_irql(vector)
}

/// `HalGetMessageRoutingInfo`: how a message-signalled interrupt for
/// the request's processors is to be delivered. NK remaps no
/// interrupts and addresses processors physically, so a message is
/// delivered as it stands: for a message the answer is its own address
/// and data, and for a request still to be composed, the request's
/// destination mode. `STATUS_INVALID_PARAMETER`, with nothing written,
/// for a target or a mode such a machine cannot route
/// (`crate::lib::hal::interrupt::message_routable_in_group`).
///
/// # Safety
/// `request` is readable; `routing` points to the 0x60 bytes of the
/// answer, writable.
pub(crate) unsafe extern "C" fn HalGetMessageRoutingInfo(
    request: *const HAL_MESSAGE_ROUTING_REQUEST,
    routing: *mut HAL_MESSAGE_ROUTING,
) -> NTSTATUS {
    // SAFETY: `request` is a readable `HAL_MESSAGE_ROUTING_REQUEST` per `HalGetMessageRoutingInfo`'s contract.
    let req = unsafe { request.read_unaligned() };
    let group_online = smp::online_group(req.Target.Group);
    if !message_routable_in_group(
        req.Kind,
        req.Target.Mask as u64,
        req.DestinationMode,
        group_online,
    ) {
        return STATUS_INVALID_PARAMETER;
    }
    let write_field = |offset: usize, value: u32| {
        let slot = routing.wrapping_byte_add(offset).cast::<u32>();
        // SAFETY: `offset` is a `u32` field offset inside `HAL_MESSAGE_ROUTING`, and
        // `routing` points to a writable `0x60`-byte `HAL_MESSAGE_ROUTING` per caller contract.
        unsafe { slot.write_unaligned(value) };
    };
    write_field(core::mem::offset_of!(HAL_MESSAGE_ROUTING, Count), 1);
    if req.Kind == HAL_MESSAGE_KIND_MESSAGE {
        write_field(
            core::mem::offset_of!(HAL_MESSAGE_ROUTING, Type),
            HAL_ROUTING_MESSAGE,
        );
        write_field(
            core::mem::offset_of!(HAL_MESSAGE_ROUTING, AddressHigh),
            req.AddressHigh,
        );
        write_field(
            core::mem::offset_of!(HAL_MESSAGE_ROUTING, AddressLow),
            req.AddressLow,
        );
        write_field(
            core::mem::offset_of!(HAL_MESSAGE_ROUTING, Data),
            u32::from(req.Data),
        );
    } else {
        write_field(
            core::mem::offset_of!(HAL_MESSAGE_ROUTING, Type),
            HAL_ROUTING_REQUEST,
        );
        write_field(
            core::mem::offset_of!(HAL_MESSAGE_ROUTING, AddressLow),
            req.DestinationMode,
        );
    }
    STATUS_SUCCESS
}

/// `HalGetMemoryCachingRequirements`: the caching (a
/// `MEMORY_CACHING_TYPE`) that firmware requires of mappings of the
/// physical range. Windows keeps a table of the ranges firmware
/// described so; NK takes no such description from firmware (`_address` and
/// `_length` are ignored) and
/// answers as Windows does for a range in no entry of an empty table:
/// the type is set to zero and the status is `STATUS_UNSUCCESSFUL`.
/// Without somewhere to put the type: `STATUS_INVALID_PARAMETER`.
///
/// # Safety
/// `caching` is null or writable.
pub(crate) unsafe extern "C" fn HalGetMemoryCachingRequirements(
    _address: u64,
    _length: usize,
    caching: *mut u32,
) -> NTSTATUS {
    if caching.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe { caching.write_unaligned(0) };
    STATUS_UNSUCCESSFUL
}
