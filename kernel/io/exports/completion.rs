//! WDK driver DDI exports extracted from `kernel/io/completion.rs`.

#![allow(non_snake_case)]

use super::super::completion::*;
use crate::kcore::seh::DriverFn;
use crate::object::object;
use core::ffi::c_void;
use core::mem::size_of;

/// [`IoSetIoCompletion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/):
/// post a completion packet onto an `IO_COMPLETION_TYPE` object from kernel mode.
///
/// # Safety
/// `io_completion` must be a live `IO_COMPLETION_TYPE` object pointer.
pub(crate) unsafe extern "C" fn IoSetIoCompletion(
    io_completion: *mut IoCompletion,
    key_context: *mut c_void,
    apc_context: *mut c_void,
    io_status: NTSTATUS,
    io_status_information: usize,
    _quota: u8,
) -> NTSTATUS {
    if io_completion.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `borrow_verified` validates `IO_COMPLETION_TYPE`.
    let Some(iocp) = (unsafe { object::ObRef::<IoCompletion>::borrow_verified(io_completion) })
    else {
        crate::debug::bugcheck(format_args!(
            "IoSetIoCompletion: {io_completion:p} is not a live IO_COMPLETION_TYPE object"
        ));
    };
    iocp.post(
        key_context.addr(),
        apc_context.addr(),
        io_status,
        io_status_information,
    )
}

/// `IoSetIoCompletionEx`: post a completion packet onto an `IO_COMPLETION_TYPE`
/// object, optionally using a caller-supplied mini completion packet.
///
/// # Safety
/// `io_completion` must be a live `IO_COMPLETION_TYPE` object pointer;
/// `mini_packet` is null or a live `IO_MINI_COMPLETION_PACKET_USER`.
pub(crate) unsafe extern "C" fn IoSetIoCompletionEx(
    io_completion: *mut IoCompletion,
    key_context: *mut c_void,
    apc_context: *mut c_void,
    io_status: NTSTATUS,
    io_status_information: usize,
    _quota: u8,
    mini_packet: *mut nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER,
) -> NTSTATUS {
    if io_completion.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `borrow_verified` validates `IO_COMPLETION_TYPE`.
    let Some(iocp) = (unsafe { object::ObRef::<IoCompletion>::borrow_verified(io_completion) })
    else {
        crate::debug::bugcheck(format_args!(
            "IoSetIoCompletionEx: {io_completion:p} is not a live IO_COMPLETION_TYPE object"
        ));
    };
    let mp_addr = if mini_packet.is_null() {
        0
    } else {
        // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
        unsafe { (*mini_packet).KeyContext = key_context };
        // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
        unsafe { (*mini_packet).ApcContext = apc_context };
        // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
        unsafe { (*mini_packet).IoStatus = io_status };
        // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
        unsafe { (*mini_packet).IoStatusInformation = io_status_information };
        mini_packet.expose_provenance()
    };
    // SAFETY: `iocp` is verified `IO_COMPLETION_TYPE` and `mp_addr` is live or 0.
    unsafe {
        iocp.post_with_mini(
            key_context.addr(),
            apc_context.addr(),
            io_status,
            io_status_information,
            mp_addr,
        )
    }
}

/// `IoAllocateMiniCompletionPacket`: allocate and initialize an
/// `IO_MINI_COMPLETION_PACKET_USER` (80 bytes, `PacketType = 4`, `Allocated = 1`).
///
/// # Safety
/// `callback`, when `Some`, is a valid WDK mini-completion callback that may be
/// invoked with `context` until freed.
pub(crate) unsafe extern "C" fn IoAllocateMiniCompletionPacket(
    callback: Option<nk_ntabi::io::PIO_MINI_COMPLETION_PACKET_CALLBACK>,
    context: *mut c_void,
) -> *mut nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER {
    let Ok(mut block) = crate::memory::pool::PoolBlock::try_alloc_zeroed(
        size_of::<nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER>(),
        TAG_MINI_PACKET,
    ) else {
        return core::ptr::null_mut();
    };
    let mp = block
        .as_mut_ptr()
        .cast::<nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER>();
    // SAFETY: `mp` is fresh zeroed pool storage of exact `IO_MINI_COMPLETION_PACKET_USER` size.
    unsafe { (*mp).PacketType = IO_MINI_COMPLETION_PACKET_TYPE };
    // SAFETY: `mp` is fresh zeroed pool storage of exact `IO_MINI_COMPLETION_PACKET_USER` size.
    unsafe { (*mp).MiniPacketCallback = DriverFn::new(callback) };
    // SAFETY: `mp` is fresh zeroed pool storage of exact `IO_MINI_COMPLETION_PACKET_USER` size.
    unsafe { (*mp).Context = context };
    // SAFETY: `mp` is fresh zeroed pool storage of exact `IO_MINI_COMPLETION_PACKET_USER` size.
    unsafe { (*mp).Allocated = 1 };
    block
        .into_raw()
        .cast::<nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER>()
}

/// `IoInitializeMiniCompletionPacket`: initialize a caller-embedded
/// `IO_MINI_COMPLETION_PACKET_USER` (`PacketType = 4`, `Allocated = 0`).
///
/// # Safety
/// `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER` storage.
pub(crate) unsafe extern "C" fn IoInitializeMiniCompletionPacket(
    mini_packet: *mut nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER,
    callback: Option<nk_ntabi::io::PIO_MINI_COMPLETION_PACKET_CALLBACK>,
    context: *mut c_void,
) {
    if mini_packet.is_null() {
        return;
    }
    // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
    unsafe { (*mini_packet).PacketType = IO_MINI_COMPLETION_PACKET_TYPE };
    // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
    unsafe { (*mini_packet).MiniPacketCallback = DriverFn::new(callback) };
    // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
    unsafe { (*mini_packet).Context = context };
    // SAFETY: caller guarantees non-null `mini_packet` points to writable `IO_MINI_COMPLETION_PACKET_USER`.
    unsafe { (*mini_packet).Allocated = 0 };
}

/// `IoFreeMiniCompletionPacket`: clear callback and release a pool-allocated
/// mini completion packet returned by [`IoAllocateMiniCompletionPacket`].
///
/// # Safety
/// `mini_packet` is null or a live `IO_MINI_COMPLETION_PACKET_USER`.
pub(crate) unsafe extern "C" fn IoFreeMiniCompletionPacket(
    mini_packet: *mut nk_ntabi::io::IO_MINI_COMPLETION_PACKET_USER,
) {
    if mini_packet.is_null() {
        return;
    }
    // SAFETY: caller guarantees non-null `mini_packet` points to a live `IO_MINI_COMPLETION_PACKET_USER`.
    unsafe { (*mini_packet).MiniPacketCallback = DriverFn::NULL };
    // SAFETY: caller guarantees non-null `mini_packet` points to a live `IO_MINI_COMPLETION_PACKET_USER`.
    let allocated = unsafe { (*mini_packet).Allocated };
    if allocated != 0 {
        // SAFETY: `mini_packet` was pool-allocated by `IoAllocateMiniCompletionPacket` and is no longer referenced.
        drop(unsafe { crate::memory::pool::PoolBlock::adopt(mini_packet.cast()) });
    }
}
