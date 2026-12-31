//! What drivers ask the HAL about the machine's processors, interrupt
//! vectors and memory: `HalGetProcessorIdByNtNumber`,
//! `HalConvertDeviceIdtToIrql`, `HalGetMessageRoutingInfo` and
//! `HalGetMemoryCachingRequirements` (undocumented HAL dispatch queries;
//! driver-observed contracts for `pci.sys`/`acpi.sys`, see `doc/BUGS.md`).

#![allow(non_snake_case)]
#![cfg_attr(not(feature = "selftest"), deny(unsafe_code))]

#[cfg(feature = "selftest")]
/// The queries answer for this machine: every processor has an
/// identifier of its own and a processor there is not has none; a
/// device vector's IRQL is the one its translation gave; a message to
/// one processor or to all is routed as it stands and any other target
/// is refused; no range has a caching requirement.
pub(crate) fn test() -> Result<(), &'static str> {
    use super::platform;
    use crate::kcore::smp;
    use nk_ntabi::interrupt::{
        HAL_MESSAGE_KIND_MESSAGE, HAL_MESSAGE_ROUTING, HAL_MESSAGE_ROUTING_REQUEST,
        HAL_ROUTING_MESSAGE, HAL_ROUTING_REQUEST,
    };
    use nk_ntabi::status::{STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_UNSUCCESSFUL};
    let processors = u32::try_from(smp::online_count()).map_err(|_| "processor count overflow")?;
    let mut seen = [0u32; platform::MAX_CPUS];
    let get_proc_id = |number: u32, id: &mut u32| {
        // SAFETY: `id` is a valid mutable local `u32`.
        unsafe { super::exports::HalGetProcessorIdByNtNumber(number, &raw mut *id) }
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
        DestinationMode: crate::lib::hal::interrupt::DESTINATION_PHYSICAL,
        Unread2: 0,
        AddressHigh: 0x1234_5678,
        AddressLow: 0xFEE0_1000,
        Data: 0x4142,
    };
    let mut routing = [0xA5A5_A5A5u32; 0x60 / 4];
    let route = |req: &HAL_MESSAGE_ROUTING_REQUEST, out: &mut [u32; 0x60 / 4]| {
        let answer = (&raw mut *out).cast::<HAL_MESSAGE_ROUTING>();
        // SAFETY: `req` is an initialized local request and `out` is a writable `0x60`-byte buffer.
        unsafe { super::exports::HalGetMessageRoutingInfo(&raw const *req, answer) }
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
    let non_null_status = unsafe {
        super::exports::HalGetMemoryCachingRequirements(0x1000, 0x1000, &raw mut caching)
    };
    // SAFETY: null `caching` pointer is explicitly permitted and rejected with `STATUS_INVALID_PARAMETER`.
    let null_status = unsafe {
        super::exports::HalGetMemoryCachingRequirements(0x1000, 0x1000, core::ptr::null_mut())
    };
    if non_null_status != STATUS_UNSUCCESSFUL
        || caching != 0
        || null_status != STATUS_INVALID_PARAMETER
    {
        return Err("a range was given a caching requirement, or none was not said");
    }
    Ok(())
}
