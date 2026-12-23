//! WDK driver DDI exports for ALPC and legacy LPC (`Alpc*`, `Lpc*`).

#![allow(non_snake_case)]

use super::lpc::lpc_send_wait_receive_owned;
use super::{AlpcPort, MAX_INLINE_MSG, port_max_message_total};
use crate::object::object::ObRef;
use crate::syscall::capture::{PreviousMode, ddi};
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::alpc::{ALPC_MESSAGE_ATTRIBUTES, PORT_MESSAGE};
use nk_ntabi::status::{
    NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER, STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SUCCESS,
};

/// `AlpcInitializeMessageAttribute`: initialize an `ALPC_MESSAGE_ATTRIBUTES`
/// header and report the required buffer size.
///
/// # Safety
/// `buffer` is null or writable for `buffer_size` bytes; `required_size` is
/// writable when non-null.
pub(crate) unsafe extern "C" fn AlpcInitializeMessageAttribute(
    attribute_flags: u32,
    buffer: *mut ALPC_MESSAGE_ATTRIBUTES,
    buffer_size: usize,
    required_size: *mut usize,
) -> NTSTATUS {
    let needed = nk_ntabi::alpc::alpc_header_size(attribute_flags);
    if !required_size.is_null() {
        // SAFETY: per the contract.
        unsafe { required_size.write_unaligned(needed) };
    }
    if needed > buffer_size {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if !buffer.is_null() {
        // SAFETY: `buffer` is valid for at least `needed` bytes.
        unsafe {
            buffer.write_unaligned(ALPC_MESSAGE_ATTRIBUTES {
                AllocatedAttributes: attribute_flags,
                ValidAttributes: 0,
            });
        }
    }
    STATUS_SUCCESS
}

/// `AlpcGetMessageAttribute`: return a pointer to the requested single
/// attribute inside `buffer`, or null if not allocated or invalid.
///
/// # Safety
/// `buffer` is null or points to a valid `ALPC_MESSAGE_ATTRIBUTES` header.
pub(crate) unsafe extern "C" fn AlpcGetMessageAttribute(
    buffer: *mut ALPC_MESSAGE_ATTRIBUTES,
    attribute_flag: u32,
) -> *mut c_void {
    if buffer.is_null() || attribute_flag == 0 || !attribute_flag.is_power_of_two() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    let allocated = unsafe { (*buffer).AllocatedAttributes };
    match nk_ntabi::alpc::alpc_attr_offset(allocated, attribute_flag) {
        Some(off) => buffer.cast::<u8>().wrapping_add(off).cast(),
        None => core::ptr::null_mut(),
    }
}

/// `LpcRequestPort`: send an asynchronous LPC datagram directly on a live port
/// object pointer (no temporary kernel handle round-trip).
///
/// # Safety
/// `port_object` is a live `AlpcPort` object body; `request_message` is a valid
/// kernel-mode `PORT_MESSAGE`.
pub(crate) unsafe extern "C" fn LpcRequestPort(
    port_object: *mut AlpcPort,
    request_message: *const PORT_MESSAGE,
) -> NTSTATUS {
    if port_object.is_null() || request_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `port_object` is a live OB-managed object per contract; verify type via downcast.
    let Ok(port_obj) = (unsafe { ObRef::new(port_object.cast()) }).downcast::<AlpcPort>() else {
        return STATUS_OBJECT_TYPE_MISMATCH;
    };
    // SAFETY: kernel-mode `request_message` pointer per contract.
    let mut msg = match unsafe {
        ddi::capture_port_message(request_message, MAX_INLINE_MSG, PreviousMode::Kernel)
    } {
        Ok(m) => m,
        Err(st) => return st.as_raw(),
    };
    // `LpcRequestPort` always sends a new datagram and ignores any stale `MessageId`.
    msg.0.MessageId = 0;
    match lpc_send_wait_receive_owned(
        &port_obj,
        nk_ntabi::alpc::ALPC_MSGFLG_RELEASE_MESSAGE,
        Some(msg),
        None,
        None,
    ) {
        Ok(_) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `LpcSendWaitReceivePort`: kernel-mode LPC/ALPC send/receive directly on a
/// live port object pointer (no temporary kernel handle round-trip).
///
/// # Safety
/// `port_object` is a live `AlpcPort` object body; message/length/timeout
/// pointers are valid kernel-mode pointers when non-null.
pub(crate) unsafe extern "C" fn LpcSendWaitReceivePort(
    port_object: *mut AlpcPort,
    flags: u32,
    send_message: *const PORT_MESSAGE,
    receive_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    timeout: *const i64,
) -> NTSTATUS {
    if port_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `port_object` is a live OB-managed object per contract; verify type via downcast.
    let Ok(port_obj) = (unsafe { ObRef::new(port_object.cast()) }).downcast::<AlpcPort>() else {
        return STATUS_OBJECT_TYPE_MISMATCH;
    };
    let send_owned = if send_message.is_null() {
        None
    } else {
        // SAFETY: kernel-mode `send_message` pointer per contract.
        match unsafe {
            ddi::capture_port_message(send_message, MAX_INLINE_MSG, PreviousMode::Kernel)
        } {
            Ok(m) => Some(m),
            Err(st) => return st.as_raw(),
        }
    };
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: kernel-mode `timeout` pointer per contract.
        Some(unsafe { timeout.read_unaligned() })
    };
    let recv_max = if receive_message.is_null() {
        None
    } else if !buffer_length.is_null() {
        // SAFETY: kernel-mode `buffer_length` pointer per contract.
        Some(unsafe { buffer_length.read_unaligned() })
    } else {
        Some(port_max_message_total(port_obj.id))
    };
    let recv_out =
        match lpc_send_wait_receive_owned(&port_obj, flags, send_owned, recv_max, timeout_val) {
            Ok(r) => r,
            Err(st) => return st,
        };
    if let Some((hdr, payload)) = recv_out {
        let total = size_of::<PORT_MESSAGE>() + payload.len();
        let mut wire = match crate::rt::try_vec_with_capacity::<u8>(total) {
            Ok(v) => v,
            Err(st) => return st.as_raw(),
        };
        wire.extend_from_slice(crate::syscall::pod::IntoBytes::as_bytes(&hdr));
        wire.extend_from_slice(&payload);
        // SAFETY: kernel-mode `receive_message` has room for `total <= recv_max` bytes.
        let cp =
            unsafe { ddi::copy_to_caller(receive_message.cast(), &wire, PreviousMode::Kernel) };
        if let Err(st) = cp {
            return st.as_raw();
        }
        if !buffer_length.is_null() {
            // SAFETY: kernel-mode `buffer_length` is writable per contract.
            unsafe { buffer_length.write_unaligned(total) };
        }
    }
    STATUS_SUCCESS
}
