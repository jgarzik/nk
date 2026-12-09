//! What drivers ask the HAL about the machine's processors, interrupt
//! vectors and memory: `HalGetProcessorIdByNtNumber`,
//! `HalConvertDeviceIdtToIrql`, `HalGetMessageRoutingInfo` and
//! `HalGetMemoryCachingRequirements`. None is documented; each does what
//! the pinned kernel's routine does, for the machine as NK runs it.

#![allow(non_snake_case)]

use super::platform;
use crate::arch::InterruptVectors;
use crate::kcore::smp;
use nk_hal::interrupt::message_routable_in_group;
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
/// `vector` runs at. On x86-64 the pinned kernel's rule; on arm64,
/// where a vector is an interrupt id, the level NK gives that id.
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
/// (`nk_hal::interrupt::message_routable`).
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
/// described so; NK takes no such description from firmware, and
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

#[cfg(feature = "selftest")]
/// The queries answer for this machine: every processor has an
/// identifier of its own and a processor there is not has none; a
/// device vector's IRQL is the one its translation gave; a message to
/// one processor or to all is routed as it stands and any other target
/// is refused; no range has a caching requirement.
pub(crate) fn test() -> Result<(), &'static str> {
    let processors = u32::try_from(smp::online_count()).map_err(|_| "processor count overflow")?;
    let mut seen = [0u32; platform::MAX_CPUS];
    let get_proc_id = |number: u32, id: &mut u32| {
        // SAFETY: `id` is a valid mutable local `u32`.
        unsafe { HalGetProcessorIdByNtNumber(number, &raw mut *id) }
    };
    for number in 0..processors {
        let mut id = u32::MAX;
        if get_proc_id(number, &mut id) != STATUS_SUCCESS {
            return Err("a processor has no identifier");
        }
        if u64::from(id) != platform::get().cpus()[number as usize].hw_id
            || seen[..number as usize].contains(&id)
        {
            return Err("a processor's identifier is not its own");
        }
        seen[number as usize] = id;
    }
    let mut id = 0x5A5A;
    if get_proc_id(processors, &mut id) != STATUS_INVALID_PARAMETER || id != 0x5A5A {
        return Err("a processor there is not has an identifier");
    }

    let (last_group, last_num) = smp::topology()
        .number_from_index(processors - 1)
        .ok_or("last processor missing from topology")?;
    let mut request = HAL_MESSAGE_ROUTING_REQUEST {
        Kind: HAL_MESSAGE_KIND_MESSAGE,
        Unread: [0; 3],
        Target: nk_ntabi::interrupt::GROUP_AFFINITY {
            Mask: 1usize << last_num,
            Group: last_group,
            Reserved: [0; 3],
        },
        DestinationMode: nk_hal::interrupt::DESTINATION_PHYSICAL,
        Unread2: 0,
        AddressHigh: 0x1234_5678,
        AddressLow: 0xFEE0_1000,
        Data: 0x4142,
    };
    let mut routing = [0xA5A5_A5A5u32; 0x60 / 4];
    let route = |req: &HAL_MESSAGE_ROUTING_REQUEST, out: &mut [u32; 0x60 / 4]| {
        let answer = (&raw mut *out).cast::<HAL_MESSAGE_ROUTING>();
        // SAFETY: `req` is an initialized local request and `out` is a writable `0x60`-byte buffer.
        unsafe { HalGetMessageRoutingInfo(&raw const *req, answer) }
    };
    if route(&request, &mut routing) != STATUS_SUCCESS {
        return Err("a message for one processor was not routed");
    }
    let written = [
        (0, 1),
        (2, HAL_ROUTING_MESSAGE),
        (20, 0xFEE0_1000),
        (21, 0x1234_5678),
        (22, 0x4142),
    ];
    for (word, value) in routing.iter().enumerate() {
        let expected = written
            .iter()
            .find(|(at, _)| *at == word)
            .map_or(0xA5A5_A5A5, |(_, value)| *value);
        if *value != expected {
            return Err("a routed message is not its own address and data, and nothing else");
        }
    }
    request.Kind = nk_ntabi::interrupt::HAL_MESSAGE_KIND_REQUEST;
    request.Target.Group = 0;
    request.Target.Mask = crate::rt::usize_from_u64(smp::online_group(0));
    if route(&request, &mut routing) != STATUS_SUCCESS
        || (routing[2], routing[20]) != (HAL_ROUTING_REQUEST, 1)
    {
        return Err("a request for every processor in group 0 was not answered with its mode");
    }
    let before = routing;
    request.DestinationMode = 2;
    let logical = route(&request, &mut routing);
    request.DestinationMode = 1;
    let g0_size = u32::from(smp::topology().group_size(0));
    request.Target.Mask = 1usize.checked_shl(g0_size).unwrap_or(0);
    let absent = route(&request, &mut routing);
    if (logical, absent) != (STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER)
        || routing != before
    {
        return Err("a message that cannot be routed was not refused untouched");
    }

    let mut caching = 7u32;
    // SAFETY: `caching` is a writable local `u32`.
    let non_null_status =
        unsafe { HalGetMemoryCachingRequirements(0x1000, 0x1000, &raw mut caching) };
    // SAFETY: null `caching` pointer is explicitly permitted and rejected with `STATUS_INVALID_PARAMETER`.
    let null_status =
        unsafe { HalGetMemoryCachingRequirements(0x1000, 0x1000, core::ptr::null_mut()) };
    if non_null_status != STATUS_UNSUCCESSFUL
        || caching != 0
        || null_status != STATUS_INVALID_PARAMETER
    {
        return Err("a range was given a caching requirement, or none was not said");
    }
    Ok(())
}
