//! WDK driver DDI exports extracted from `kernel/io/wmi.rs`.

#![allow(non_snake_case)]

use super::super::device;
use super::super::wmi::*;
use crate::memory::pool::{self};
use crate::object::object::ObRef;
use crate::{debug, object};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::etw::*;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// [`IoWMIRegistrationControl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiregistrationcontrol).
///
/// Registering returns at once; a worker thread then sends the device
/// `IRP_MN_REGINFO_EX`, and `IRP_MN_REGINFO` if the driver fails that.
/// Deregistering waits for a request that is with the driver. Statuses
/// are Windows': a device registered already
/// (`STATUS_OBJECT_NAME_EXISTS`, a success), one not registered and an
/// unknown action (`STATUS_INVALID_PARAMETER`).
///
/// An action that carries `WMIREG_FLAG_TRACE_PROVIDER`, and with it the
/// bits that ask for trace notifications (what `partmgr.sys` and
/// `volmgr.sys` pass), is taken without those bits, as the pinned kernel
/// takes it while WMI runs: the device is registered as any other. No
/// trace session exists to enable it, so the notifications are never
/// due.
///
/// Partial: a registration by callback (`WMIREG_FLAG_CALLBACK`, which
/// names a routine where the device would be) is the way WPP registered
/// before `EtwRegisterClassicProvider` existed. NK does not take it and
/// answers `STATUS_UNSUCCESSFUL`, as Windows does while WMI is not
/// running.
///
/// # Safety
/// `device` is a live device object, unless the action is by callback.
/// Called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn IoWMIRegistrationControl(
    device: *mut DEVICE_OBJECT,
    action: u32,
) -> NTSTATUS {
    if action & FLAG_CALLBACK != 0 {
        return STATUS_UNSUCCESSFUL;
    }
    let action = action & !TRACE_BITS;
    // SAFETY: per the contract.
    unsafe { device::check(device, "IoWMIRegistrationControl") };
    match action {
        REGISTER => {
            // SAFETY: per the contract, `device` is a live `DEVICE_OBJECT`.
            let held = unsafe { ObRef::new_typed(device) };
            register(held)
        }
        DEREGISTER => deregister(device.addr()),
        REREGISTER => match deregister(device.addr()) {
            status if nt_success(status) => {
                // SAFETY: per the contract, `device` is a live `DEVICE_OBJECT`.
                let held = unsafe { ObRef::new_typed(device) };
                register(held)
            }
            status => status,
        },
        UPDATE_GUIDS => {
            let start = WMI.lock().registry.update(device.addr());
            match start {
                None => STATUS_INVALID_PARAMETER,
                Some(start) => {
                    if start {
                        start_worker();
                    }
                    STATUS_SUCCESS
                }
            }
        }
        BLOCK_IRPS => {
            if WMI.lock().registry.block(device.addr()) {
                STATUS_SUCCESS
            } else {
                STATUS_INVALID_PARAMETER
            }
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}

/// [`IoWMIOpenBlock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiopenblock):
/// open a WMI data block, by its GUID, to query it, set it or run its
/// methods. A block no registered device's registration names is not
/// there: `STATUS_WMI_GUID_NOT_FOUND`, as the pinned kernel answers
/// such an open (`WmipOpenBlock`), and nothing is written.
///
/// For a block registered by a live driver (e.g. `kbdclass.sys`
/// `MSKeyboard_ExtendedID` queried by `win32kbase.sys` when attaching a USB
/// HID keyboard), returns a referenced `WMI_GUID_TYPE` object so the caller
/// can proceed through `IoWMIHandleToInstanceName` / `ObDereferenceObject`.
///
/// # Safety
/// `guid` is readable; `data_block_object` is writable.
pub(crate) unsafe extern "C" fn IoWMIOpenBlock(
    guid: *const GUID,
    desired_access: u32,
    data_block_object: *mut *mut WmiGuidBlock,
) -> NTSTATUS {
    if guid.is_null() || data_block_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract: a GUID is sixteen bytes.
    let name = unsafe { guid.cast::<[u8; 16]>().read_unaligned() };
    if desired_access & TRACELOG_REGISTER_GUIDS != 0 {
        debug::bugcheck(format_args!(
            "IoWMIOpenBlock: opening the WMI block {name:02x?} for tracelog registration \
             (access {desired_access:#x}) is not implemented"
        ));
    }
    // `WMIGUID_NOTIFICATION` opens succeed even before a provider registers the
    // GUID so consumers (e.g., `mrxsmb.sys`) can attach a callback via
    // `IoWMISetNotificationCallback`.
    if desired_access & WMIGUID_NOTIFICATION == 0 && !WMI.lock().registry.registers(&name) {
        return STATUS_WMI_GUID_NOT_FOUND;
    }
    let Some(obj) =
        object::object::create_in_place(object::object::InitValue(WmiGuidBlock::new(name)))
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: per the contract; transfers the initial creation reference to the caller.
    unsafe { data_block_object.write(obj.into_typed_raw()) };
    STATUS_SUCCESS
}

/// [`IoWMIDeviceObjectToProviderId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmideviceobjecttoproviderid):
/// the provider id a registered device has; zero for one that is not
/// registered. Callable at `DISPATCH_LEVEL`.
pub(crate) extern "C" fn IoWMIDeviceObjectToProviderId(device: *mut DEVICE_OBJECT) -> u32 {
    WMI.lock().registry.provider_id(device.addr())
}

/// [`IoWMIHandleToInstanceName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmihandletoinstancename):
/// resolve a device `FILE_OBJECT` handle to its PnP WMI instance name
/// (`<DeviceInstanceId>_0`), verifying a device in the handle's stack
/// registered `data_block_object`'s GUID.
///
/// # Safety
/// `data_block_object` is a `WMI_GUID_TYPE` object; `instance_name` is writable.
pub(crate) unsafe extern "C" fn IoWMIHandleToInstanceName(
    data_block_object: *mut WmiGuidBlock,
    device_handle: *mut c_void,
    instance_name: *mut nk_ntabi::io::UNICODE_STRING,
) -> NTSTATUS {
    if instance_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `data_block_object` is a `WMI_GUID_TYPE` object.
    let Some(guid) = (unsafe { block_guid(data_block_object) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: `IoWMIHandleToInstanceName` is a kernel DDI.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    let file_ref = match object::handle::lookup::<FILE_OBJECT, object::handle::NoAccess>(
        nk_ntabi::ob::Handle::from_u64(device_handle as u64),
        &rq,
    ) {
        Ok(found) => found,
        Err(st) => return st.as_raw(),
    };
    // SAFETY: `file_ref` holds a live `FILE_OBJECT`.
    let dev = unsafe { (*file_ref.as_ptr()).DeviceObject };
    if dev.is_null() {
        return STATUS_WMI_INSTANCE_NOT_FOUND;
    }
    // Find the stack's base PDO and verify at least one device in the stack
    // registered `guid`.
    // SAFETY: `dev` is live while `file_ref` is held.
    let dev_ptr = unsafe { device::DevPtr::from_raw(dev) };
    let pdo_ref = device::attachment_base_ref(&dev_ptr);
    let pdo = pdo_ref.as_ptr();
    let providers = referenced_providers(&guid);
    let mut stack_matches = false;
    for (prov_ref, _) in &providers {
        let prov_dev = device::DevPtr::from_ref(prov_ref);
        let prov_pdo = device::attachment_base_ref(&prov_dev);
        if prov_pdo.as_ptr() == pdo {
            stack_matches = true;
            break;
        }
    }
    let node_opt = if stack_matches {
        crate::pnp::node::get(pdo.addr())
    } else {
        None
    };
    drop(pdo_ref);
    let Some(node) = node_opt else {
        return STATUS_WMI_INSTANCE_NOT_FOUND;
    };
    let mut units: Vec<u16> = node.instance.encode_utf16().collect();
    units.push(u16::from(b'_'));
    units.push(u16::from(b'0'));
    let byte_len = units.len() * 2;
    let max_len = byte_len + 2;
    let (Ok(len_u16), Ok(max_u16)) = (u16::try_from(byte_len), u16::try_from(max_len)) else {
        return STATUS_NAME_TOO_LONG;
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc(max_len, TAG) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let buf = block.as_mut_ptr().cast::<u16>();
    // SAFETY: `buf` holds `max_len` bytes (`units.len() + 1` u16s) and does not overlap `units`.
    unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), buf, units.len()) };
    let term = buf.wrapping_add(units.len());
    // SAFETY: `term` points to the trailing NUL slot within `buf`.
    unsafe { term.write(0) };
    let out_us = nk_ntabi::io::UNICODE_STRING {
        Length: len_u16,
        MaximumLength: max_u16,
        Buffer: block.into_raw().cast::<u16>(),
    };
    // SAFETY: caller guarantees non-null `instance_name` is writable.
    unsafe { instance_name.write_unaligned(out_us) };
    STATUS_SUCCESS
}

/// [`IoWMIQuerySingleInstance`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiquerysingleinstance):
/// send `IRP_MN_QUERY_SINGLE_INSTANCE` to the registered provider(s) for
/// `data_block_object`'s GUID and copy the resulting `WNODE_SINGLE_INSTANCE`
/// into `out_buffer`.
///
/// # Safety
/// Pointer arguments must satisfy the WDM `IoWMIQuerySingleInstance` contract.
pub(crate) unsafe extern "C" fn IoWMIQuerySingleInstance(
    data_block_object: *mut WmiGuidBlock,
    instance_name: *const nk_ntabi::io::UNICODE_STRING,
    in_out_buffer_size: *mut u32,
    out_buffer: *mut c_void,
) -> NTSTATUS {
    if instance_name.is_null() || in_out_buffer_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let Some(guid) = (unsafe { block_guid(data_block_object) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees non-null `instance_name` is readable.
    let name_us = unsafe { instance_name.read_unaligned() };
    // SAFETY: caller guarantees non-null `in_out_buffer_size` is readable.
    let caller_size = unsafe { in_out_buffer_size.read_unaligned() } as usize;
    if name_us.Length == 0 || name_us.Buffer.is_null() || (name_us.Length & 1) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let name_bytes = usize::from(name_us.Length);
    // `WNODE_SINGLE_INSTANCE`: 0x40-byte header + 2-byte length + UTF-16 name, aligned to 8.
    const OFFSET_INSTANCE_NAME: usize = 0x40;
    const OFFSET_INSTANCE_NAME_U32: u32 = 0x40;
    let data_block_offset = (OFFSET_INSTANCE_NAME + 2 + name_bytes).next_multiple_of(8);
    let buf_size = caller_size.max(data_block_offset + 64);
    let (Ok(data_off_u32), Ok(buf_size_u32)) =
        (u32::try_from(data_block_offset), u32::try_from(buf_size))
    else {
        return STATUS_INVALID_PARAMETER;
    };

    let providers = referenced_providers(&guid);
    if providers.is_empty() {
        return STATUS_WMI_INSTANCE_NOT_FOUND;
    }
    for (prov_ref, prov_id) in providers {
        let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(buf_size, TAG) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let buf = block.as_mut_ptr();
        let hdr = buf.cast::<WNODE_HEADER>();
        // SAFETY: `guid` is a 16-byte `[u8; 16]` array matching `GUID`'s size.
        let guid_val = unsafe { guid.as_ptr().cast::<GUID>().read_unaligned() };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + 64` bytes.
        unsafe { (*hdr).BufferSize = buf_size_u32 };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + 64` bytes.
        unsafe { (*hdr).ProviderId = prov_id };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + 64` bytes.
        unsafe { (*hdr).Guid = guid_val };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + 64` bytes.
        unsafe { (*hdr).Flags = WNODE_FLAG_SINGLE_INSTANCE };
        let off_name_slot = buf.wrapping_add(0x30).cast::<u32>();
        // SAFETY: `0x30 + 4 <= buf_size`.
        unsafe { off_name_slot.write_unaligned(OFFSET_INSTANCE_NAME_U32) };
        let inst_idx_slot = buf.wrapping_add(0x34).cast::<u32>();
        // SAFETY: `0x34 + 4 <= buf_size`.
        unsafe { inst_idx_slot.write_unaligned(0) }; // InstanceIndex
        let data_off_slot = buf.wrapping_add(0x38).cast::<u32>();
        // SAFETY: `0x38 + 4 <= buf_size`.
        unsafe { data_off_slot.write_unaligned(data_off_u32) };
        let size_data_slot = buf.wrapping_add(0x3C).cast::<u32>();
        // SAFETY: `0x3C + 4 <= buf_size`.
        unsafe { size_data_slot.write_unaligned(0) }; // SizeDataBlock
        let name_len_slot = buf.wrapping_add(OFFSET_INSTANCE_NAME).cast::<u16>();
        // SAFETY: `OFFSET_INSTANCE_NAME + 2 <= buf_size`.
        unsafe { name_len_slot.write_unaligned(name_us.Length) };
        let name_dst = buf.wrapping_add(OFFSET_INSTANCE_NAME + 2);
        // SAFETY: `OFFSET_INSTANCE_NAME + 2 + name_bytes <= buf_size` and `name_us.Buffer` is readable for `name_bytes`.
        unsafe {
            core::ptr::copy_nonoverlapping(name_us.Buffer.cast::<u8>(), name_dst, name_bytes)
        };
        let dev = prov_ref.as_ptr();
        let buf = block.into_raw();
        // SAFETY: `dev` is held by `prov_ref`; `buf` is `buf_size` bytes of pool
        // kept live across `send_query` (and intentionally leaked on `None` or SEH unwind).
        let answered =
            unsafe { send_query(dev, IRP_MN_QUERY_SINGLE_INSTANCE, &guid, buf, buf_size) };
        let Some((status, written)) = answered else {
            return STATUS_UNSUCCESSFUL;
        };
        let _buf_guard = CompletedWmiBuf(buf);
        if status == STATUS_WMI_INSTANCE_NOT_FOUND || status == STATUS_WMI_GUID_NOT_FOUND {
            continue;
        }
        if status == STATUS_BUFFER_TOO_SMALL || written == NEEDED_ONLY {
            // SAFETY: `buf` holds at least 4 bytes.
            let needed = unsafe { buf.cast::<u32>().read_unaligned() };
            drop(_buf_guard);
            // SAFETY: per the contract.
            unsafe { in_out_buffer_size.write_unaligned(needed) };
            return STATUS_BUFFER_TOO_SMALL;
        }
        if nt_success(status) {
            let total = written.min(buf_size);
            let total_u32 = u32::try_from(total).unwrap_or(u32::MAX);
            if total > caller_size || out_buffer.is_null() {
                drop(_buf_guard);
                // SAFETY: per the contract.
                unsafe { in_out_buffer_size.write_unaligned(total_u32) };
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: `out_buffer` is writable for `caller_size >= total` bytes and does not overlap `buf`.
            unsafe {
                core::ptr::copy_nonoverlapping(buf.cast_const(), out_buffer.cast::<u8>(), total);
            }
            // SAFETY: caller guarantees non-null `in_out_buffer_size` is writable.
            unsafe { in_out_buffer_size.write_unaligned(total_u32) };
            return STATUS_SUCCESS;
        }
        return status;
    }
    STATUS_WMI_INSTANCE_NOT_FOUND
}

/// [`IoWMIQueryAllData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiqueryalldata):
/// send `IRP_MN_QUERY_ALL_DATA` to the registered provider(s) for
/// `data_block_object`'s GUID and copy the resulting `WNODE_ALL_DATA` into
/// `out_buffer`.
///
/// # Safety
/// Pointer arguments must satisfy the WDM `IoWMIQueryAllData` contract.
pub(crate) unsafe extern "C" fn IoWMIQueryAllData(
    data_block_object: *mut WmiGuidBlock,
    in_out_buffer_size: *mut u32,
    out_buffer: *mut c_void,
) -> NTSTATUS {
    if in_out_buffer_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let Some(guid) = (unsafe { block_guid(data_block_object) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: per the contract.
    let caller_size = unsafe { in_out_buffer_size.read_unaligned() as usize };
    let providers = referenced_providers(&guid);
    if providers.is_empty() {
        return STATUS_WMI_INSTANCE_NOT_FOUND;
    }
    // `WNODE_ALL_DATA` fixed header is 0x48 bytes (WNODE_HEADER 0x30 + 6 u32s).
    let buf_size = caller_size.max(0x100);
    let Ok(buf_size_u32) = u32::try_from(buf_size) else {
        return STATUS_INVALID_PARAMETER;
    };
    for (prov_ref, prov_id) in providers {
        let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(buf_size, TAG) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let buf = block.as_mut_ptr();
        let hdr = buf.cast::<WNODE_HEADER>();
        // SAFETY: `guid` is a 16-byte `[u8; 16]` array matching `GUID`'s size.
        let guid_val = unsafe { guid.as_ptr().cast::<GUID>().read_unaligned() };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= 0x100` bytes.
        unsafe { (*hdr).BufferSize = buf_size_u32 };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= 0x100` bytes.
        unsafe { (*hdr).ProviderId = prov_id };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= 0x100` bytes.
        unsafe { (*hdr).Guid = guid_val };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= 0x100` bytes.
        unsafe { (*hdr).Flags = WNODE_FLAG_ALL_DATA | WNODE_FLAG_PDO_INSTANCE_NAMES };
        let data_off_slot = buf.wrapping_add(0x30).cast::<u32>();
        // SAFETY: `0x30 + 4 <= buf_size`.
        unsafe { data_off_slot.write_unaligned(0x48) }; // DataBlockOffset
        let dev = prov_ref.as_ptr();
        let buf = block.into_raw();
        // SAFETY: `dev` is held by `prov_ref`; `buf` is `buf_size` bytes of pool
        // kept live across `send_query` (and intentionally leaked on `None` or SEH unwind).
        let answered = unsafe { send_query(dev, IRP_MN_QUERY_ALL_DATA, &guid, buf, buf_size) };
        let Some((status, written)) = answered else {
            return STATUS_UNSUCCESSFUL;
        };
        let _buf_guard = CompletedWmiBuf(buf);
        if status == STATUS_WMI_GUID_NOT_FOUND || status == STATUS_WMI_INSTANCE_NOT_FOUND {
            continue;
        }
        if status == STATUS_BUFFER_TOO_SMALL || written == NEEDED_ONLY {
            // SAFETY: `buf` holds at least 4 bytes.
            let needed = unsafe { buf.cast::<u32>().read_unaligned() };
            drop(_buf_guard);
            // SAFETY: per the contract.
            unsafe { in_out_buffer_size.write_unaligned(needed) };
            return STATUS_BUFFER_TOO_SMALL;
        }
        if nt_success(status) {
            let total = written.min(buf_size);
            let total_u32 = u32::try_from(total).unwrap_or(u32::MAX);
            if total > caller_size || out_buffer.is_null() {
                drop(_buf_guard);
                // SAFETY: per the contract.
                unsafe { in_out_buffer_size.write_unaligned(total_u32) };
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: `out_buffer` is writable for `caller_size >= total` bytes and does not overlap `buf`.
            unsafe {
                core::ptr::copy_nonoverlapping(buf.cast_const(), out_buffer.cast::<u8>(), total);
            }
            // SAFETY: caller guarantees non-null `in_out_buffer_size` is writable.
            unsafe { in_out_buffer_size.write_unaligned(total_u32) };
            return STATUS_SUCCESS;
        }
        return status;
    }
    STATUS_WMI_INSTANCE_NOT_FOUND
}

/// [`IoWMIWriteEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiwriteevent):
/// fire a WMI event. Nobody has asked for any, so the event is dropped:
/// the block, which is the kernel's from the moment it says yes, is
/// freed. Windows frees it from a worker thread a moment later; no
/// driver can tell.
///
/// An event marked as a trace event (`WNODE_FLAG_TRACED_GUID`) goes to
/// the trace session its header names, and stays the caller's: there
/// is no session (`STATUS_INVALID_HANDLE`), after Windows' two checks
/// of its size.
///
/// # Safety
/// `event` is a pool block that begins with a `WNODE_HEADER`. Called at
/// `DISPATCH_LEVEL` or below.
pub(crate) unsafe extern "C" fn IoWMIWriteEvent(event: *mut c_void) -> NTSTATUS {
    let header = event.cast::<WNODE_HEADER>();
    let size_slot = header
        .wrapping_byte_add(core::mem::offset_of!(WNODE_HEADER, BufferSize))
        .cast::<u32>();
    // SAFETY: caller guarantees `event` begins with a readable `WNODE_HEADER`.
    let size = unsafe { size_slot.read_unaligned() };
    let flags_slot = header
        .wrapping_byte_add(core::mem::offset_of!(WNODE_HEADER, Flags))
        .cast::<u32>();
    // SAFETY: caller guarantees `event` begins with a readable `WNODE_HEADER`.
    let flags = unsafe { flags_slot.read_unaligned() };
    if flags & (WNODE_FLAG_TRACED_GUID | WNODE_FLAG_LOG_WNODE) != 0 {
        if (size as usize) < size_of::<WNODE_HEADER>() {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let traced = flags & WNODE_FLAG_TRACED_GUID != 0;
        let limit = if traced { 0xFFFF } else { 0x7FFF_FFFF };
        if size > limit {
            return STATUS_BUFFER_OVERFLOW;
        }
        if traced {
            return STATUS_INVALID_HANDLE;
        }
    }
    // SAFETY: per the contract; anything but a pool block stops the
    // system, as freeing it does on Windows.
    drop(unsafe { pool::PoolBlock::adopt(event.cast()) });
    STATUS_SUCCESS
}

/// [`WmiGetClock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wmistr/nf-wmistr-wmigetclock):
/// read the requested WMI/ETW timestamp clock (`WmiSystemTime`,
/// `WmiPerformanceCounter`, or CPU cycle counter).
pub(crate) extern "C" fn WmiGetClock(clock_type: u32, _context: *mut c_void) -> u64 {
    match clock_type {
        // WmiSystemTime / WmiClockSystemTime
        0 | 1 => crate::kcore::time::system_time(),
        // WmiClockPerformanceCounter
        2 => crate::kcore::time::read_performance_counter()
            .0
            .cast_unsigned(),
        // WmiClockCpuCycleCounter
        5 => crate::arch::counter(),
        _ => crate::kcore::time::system_time(),
    }
}

/// [`IoWMIExecuteMethod`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiexecutemethod):
/// invoke WMI method `method_id` on `instance_name` via `IRP_MN_EXECUTE_METHOD`
/// (`0x09`) against registered providers for `data_block_object`'s GUID
/// (`acpi.sys`).
///
/// # Safety
/// Pointer arguments must satisfy the WDM `IoWMIExecuteMethod` contract.
pub(crate) unsafe extern "C" fn IoWMIExecuteMethod(
    data_block_object: *mut WmiGuidBlock,
    instance_name: *const nk_ntabi::io::UNICODE_STRING,
    method_id: u32,
    in_buffer_size: u32,
    out_buffer_size: *mut u32,
    in_out_buffer: *mut u8,
) -> NTSTATUS {
    const IRP_MN_EXECUTE_METHOD: u8 = 0x09;
    const WNODE_FLAG_METHOD_ITEM: u32 = 0x0000_0008;

    if instance_name.is_null() || out_buffer_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if in_buffer_size > 0 && in_out_buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let Some(guid) = (unsafe { block_guid(data_block_object) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees non-null `instance_name` is readable.
    let name_us = unsafe { instance_name.read_unaligned() };
    // SAFETY: caller guarantees non-null `out_buffer_size` is readable.
    let caller_out_size = unsafe { out_buffer_size.read_unaligned() } as usize;
    if name_us.Length == 0 || name_us.Buffer.is_null() || (name_us.Length & 1) != 0 {
        return STATUS_INVALID_PARAMETER;
    }

    let name_bytes = usize::from(name_us.Length);
    // `WNODE_METHOD_ITEM`: 0x44-byte header + 2-byte length + UTF-16 name, aligned to 8.
    const OFFSET_INSTANCE_NAME: usize = 0x44;
    const OFFSET_INSTANCE_NAME_U32: u32 = 0x44;
    let data_block_offset = (OFFSET_INSTANCE_NAME + 2 + name_bytes).next_multiple_of(8);
    let in_len = in_buffer_size as usize;
    let payload_room = in_len.max(caller_out_size).max(64);
    let buf_size = data_block_offset + payload_room;
    let (Ok(data_off_u32), Ok(buf_size_u32)) =
        (u32::try_from(data_block_offset), u32::try_from(buf_size))
    else {
        return STATUS_INVALID_PARAMETER;
    };

    let providers = referenced_providers(&guid);
    if providers.is_empty() {
        return STATUS_WMI_INSTANCE_NOT_FOUND;
    }
    for (prov_ref, prov_id) in providers {
        let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(buf_size, TAG) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let buf = block.as_mut_ptr();
        let hdr = buf.cast::<WNODE_HEADER>();
        // SAFETY: `guid` is a 16-byte `[u8; 16]` array matching `GUID`'s size.
        let guid_val = unsafe { guid.as_ptr().cast::<GUID>().read_unaligned() };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + in_len` bytes.
        unsafe { (*hdr).BufferSize = buf_size_u32 };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + in_len` bytes.
        unsafe { (*hdr).ProviderId = prov_id };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + in_len` bytes.
        unsafe { (*hdr).Guid = guid_val };
        // SAFETY: `buf` is freshly allocated zeroed storage of `buf_size >= data_block_offset + in_len` bytes.
        unsafe { (*hdr).Flags = WNODE_FLAG_METHOD_ITEM };
        let off_name_slot = buf.wrapping_add(0x30).cast::<u32>();
        // SAFETY: `0x30 + 4 <= buf_size`.
        unsafe { off_name_slot.write_unaligned(OFFSET_INSTANCE_NAME_U32) };
        let inst_idx_slot = buf.wrapping_add(0x34).cast::<u32>();
        // SAFETY: `0x34 + 4 <= buf_size`.
        unsafe { inst_idx_slot.write_unaligned(0) }; // InstanceIndex
        let method_id_slot = buf.wrapping_add(0x38).cast::<u32>();
        // SAFETY: `0x38 + 4 <= buf_size`.
        unsafe { method_id_slot.write_unaligned(method_id) };
        let data_off_slot = buf.wrapping_add(0x3C).cast::<u32>();
        // SAFETY: `0x3C + 4 <= buf_size`.
        unsafe { data_off_slot.write_unaligned(data_off_u32) };
        let in_sz_slot = buf.wrapping_add(0x40).cast::<u32>();
        // SAFETY: `0x40 + 4 <= buf_size`.
        unsafe { in_sz_slot.write_unaligned(in_buffer_size) };
        let name_len_slot = buf.wrapping_add(OFFSET_INSTANCE_NAME).cast::<u16>();
        // SAFETY: `OFFSET_INSTANCE_NAME + 2 <= buf_size`.
        unsafe { name_len_slot.write_unaligned(name_us.Length) };
        let name_dst = buf.wrapping_add(OFFSET_INSTANCE_NAME + 2);
        // SAFETY: `OFFSET_INSTANCE_NAME + 2 + name_bytes <= buf_size` and `name_us.Buffer` is readable for `name_bytes`.
        unsafe {
            core::ptr::copy_nonoverlapping(name_us.Buffer.cast::<u8>(), name_dst, name_bytes)
        };
        if in_len > 0 {
            let payload_dst = buf.wrapping_add(data_block_offset);
            // SAFETY: `data_block_offset + in_len <= buf_size` and caller guarantees `in_out_buffer` is readable for `in_len`.
            unsafe {
                core::ptr::copy_nonoverlapping(in_out_buffer.cast_const(), payload_dst, in_len);
            }
        }
        let dev = prov_ref.as_ptr();
        let buf = block.into_raw();
        // SAFETY: `dev` is held by `prov_ref`; `buf` is `buf_size` bytes of pool
        // kept live across `send_query` (and intentionally leaked on `None` or SEH unwind).
        let answered = unsafe { send_query(dev, IRP_MN_EXECUTE_METHOD, &guid, buf, buf_size) };
        let Some((status, written)) = answered else {
            return STATUS_UNSUCCESSFUL;
        };
        let _buf_guard = CompletedWmiBuf(buf);
        if status == STATUS_WMI_INSTANCE_NOT_FOUND || status == STATUS_WMI_GUID_NOT_FOUND {
            continue;
        }
        if status == STATUS_BUFFER_TOO_SMALL || written == NEEDED_ONLY {
            // SAFETY: `buf` holds at least 4 bytes.
            let needed = unsafe { buf.cast::<u32>().read_unaligned() };
            drop(_buf_guard);
            let out_need = needed.saturating_sub(data_off_u32);
            // SAFETY: per the contract.
            unsafe { out_buffer_size.write_unaligned(out_need) };
            return STATUS_BUFFER_TOO_SMALL;
        }
        if nt_success(status) {
            let out_off_slot = buf.wrapping_add(0x3C).cast::<u32>();
            // SAFETY: `buf` holds the returned `WNODE_METHOD_ITEM` (`0x3C + 4 <= buf_size`).
            let out_off = unsafe { out_off_slot.read_unaligned() } as usize;
            let out_len_slot = buf.wrapping_add(0x40).cast::<u32>();
            // SAFETY: `buf` holds the returned `WNODE_METHOD_ITEM` (`0x40 + 4 <= buf_size`).
            let out_len_u32 = unsafe { out_len_slot.read_unaligned() };
            let out_len = out_len_u32 as usize;
            if out_len > caller_out_size || (out_len > 0 && in_out_buffer.is_null()) {
                drop(_buf_guard);
                // SAFETY: per the contract.
                unsafe { out_buffer_size.write_unaligned(out_len_u32) };
                return STATUS_BUFFER_TOO_SMALL;
            }
            if out_len > 0 {
                if out_off.saturating_add(out_len) > buf_size {
                    return STATUS_UNSUCCESSFUL;
                }
                let src = buf.wrapping_add(out_off);
                // SAFETY: `in_out_buffer` has `caller_out_size >= out_len` bytes,
                // and `out_off + out_len <= buf_size`.
                unsafe { core::ptr::copy_nonoverlapping(src, in_out_buffer, out_len) };
            }
            // SAFETY: per the contract.
            unsafe { out_buffer_size.write_unaligned(out_len_u32) };
            return STATUS_SUCCESS;
        }
        return status;
    }
    STATUS_WMI_INSTANCE_NOT_FOUND
}

/// [`IoWMISetNotificationCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmisetnotificationcallback):
/// register a WMI event notification callback on an open WMI data block
/// (`mrxsmb.sys`).
///
/// # Safety
/// `object` must be null or a valid WMI block object returned by `IoWMIOpenBlock`.
pub(crate) unsafe extern "C" fn IoWMISetNotificationCallback(
    object: *mut WmiGuidBlock,
    _callback: *mut c_void,
    _context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    if unsafe { block_guid(object) }.is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}
