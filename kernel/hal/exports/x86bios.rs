//! WDK driver DDI exports for legacy x86 BIOS emulation (`x86Bios*`).

#![allow(non_snake_case)]
#![deny(unsafe_code)]

use core::ffi::c_void;
use nk_ntabi::status::{NTSTATUS, STATUS_NOT_SUPPORTED};

pub(crate) extern "C" fn x86BiosAllocateBuffer(
    _size: *mut u32,
    _segment: *mut u16,
    _offset: *mut u16,
) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

pub(crate) extern "C" fn x86BiosFreeBuffer(_segment: u16, _offset: u16) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

pub(crate) extern "C" fn x86BiosReadMemory(
    _segment: u16,
    _offset: u16,
    _buffer: *mut c_void,
    _size: u32,
) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

pub(crate) extern "C" fn x86BiosWriteMemory(
    _segment: u16,
    _offset: u16,
    _buffer: *const c_void,
    _size: u32,
) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

pub(crate) extern "C" fn x86BiosCall(_interrupt_number: u32, _registers: *mut c_void) -> u8 {
    0
}
