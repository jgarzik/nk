//! WDK driver DDI exports extracted from `kernel/hal/pci.rs`.

#![allow(non_snake_case)]

use super::super::pci::*;
use crate::lib::hal::pci::{self};
use core::ffi::c_void;

/// [`HalGetBusDataByOffset`](https://learn.microsoft.com/en-us/previous-versions/windows/hardware/drivers/ff546599(v=vs.85)):
/// read a function's PCI configuration space. Returns the bytes read; 0
/// for a bus that does not exist or bus data that is not
/// `PCIConfiguration`; for a slot with no function, the bytes of the
/// vendor register the request covers, set to `PCI_INVALID_VENDORID`
/// (2 for a read of the header).
///
/// # Safety
/// `buffer` is valid for `length` bytes of writes.
pub(crate) unsafe extern "C" fn HalGetBusDataByOffset(
    bus_data_type: u32,
    bus_number: u32,
    slot_number: u32,
    buffer: *mut c_void,
    offset: u32,
    length: u32,
) -> u32 {
    let Some(function) = named_function(bus_data_type, bus_number, slot_number) else {
        return 0;
    };
    let mut state = CONFIG.lock();
    let space = state.space(function);
    if space == 0 {
        return 0;
    }
    if !state.present(function) {
        drop(state);
        let len = pci::absent_read(offset, length);
        // SAFETY: `len` is at most `length`.
        unsafe { buffer.cast::<u8>().write_bytes(0xFF, len as usize) };
        return len;
    }
    let len = pci::within(offset, length, space);
    // SAFETY: per the contract; `len` is at most `length`.
    unsafe { state.copy_out(function, offset, len, buffer.cast()) };
    len
}

/// [`HalSetBusDataByOffset`](https://learn.microsoft.com/en-us/previous-versions/windows/hardware/drivers/ff546628(v=vs.85)):
/// write a function's PCI configuration space. Returns the bytes
/// written: 0 for a bus that does not exist, bus data that is not
/// `PCIConfiguration`, or a slot with no function.
///
/// # Safety
/// `buffer` is valid for `length` bytes of reads.
pub(crate) unsafe extern "C" fn HalSetBusDataByOffset(
    bus_data_type: u32,
    bus_number: u32,
    slot_number: u32,
    buffer: *mut c_void,
    offset: u32,
    length: u32,
) -> u32 {
    let Some(function) = named_function(bus_data_type, bus_number, slot_number) else {
        return 0;
    };
    let mut state = CONFIG.lock();
    let space = state.space(function);
    if space == 0 || !state.present(function) {
        return 0;
    }
    let len = pci::within(offset, length, space);
    // SAFETY: per the contract; `len` is at most `length`.
    unsafe { state.copy_in(function, offset, len, buffer.cast_const().cast()) };
    len
}
