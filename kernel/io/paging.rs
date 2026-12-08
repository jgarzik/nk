//! Paging I/O: the requests the memory manager sends a file system for
//! a section's pages, built as the pinned kernel's `IoPageReadEx` and
//! `IoSynchronousPageWriteEx` build them.
//!
//! - `Flags` = `IRP_NOCACHE | IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO`
//!   (0x43) with the thread's I/O priority in bits 17-19, which for
//!   every NK thread is normal;
//! - the MDL, its locked pages, the event and the status block are the
//!   memory manager's: completion copies the status, signals the event
//!   and frees the IRP, with no APC, and leaves the MDL alone
//!   (`irp::complete_paging`);
//! - `UserBuffer` is the MDL's virtual address, `Thread` the caller,
//!   `OriginalFileObject` the file; the next location holds the major
//!   function, the file, the MDL's byte count and the offset (key 0).
//!
//! The caller waits on its event only when the call returns
//! `STATUS_PENDING`; otherwise the request is already complete (or was
//! never sent, for want of an IRP) and the status block holds its
//! result.

use super::device::DevPtr;
use super::irp::{self, DrvIrp};
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::{NTSTATUS, STATUS_INSUFFICIENT_RESOURCES};

#[cfg(feature = "selftest")]
pub(crate) use crate::testhooks::fail_next_allocation;

/// Build and send one synchronous paging request.
///
/// # Safety
/// `file` is a live file object; `mdl` a locked MDL whose pages the
/// caller holds until `event` is signalled; `event` and `iosb` live as
/// long.
unsafe fn send(
    major: u8,
    file: *mut FILE_OBJECT,
    mdl: *mut MDL,
    offset: i64,
    event: *mut KEVENT,
    iosb: *mut IO_STATUS_BLOCK,
    sl_flags: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `file` is a live `FILE_OBJECT`.
    let raw_device = unsafe { super::file::related_device(file) };
    // SAFETY: `raw_device` is the live device returned by `related_device(file)`.
    let device = unsafe { DevPtr::from_raw(raw_device) };
    let irp = if crate::testhooks::take_paging_fail() {
        core::ptr::null_mut()
    } else {
        irp::alloc(device.stack_size())
    };
    // SAFETY: `irp` is null or freshly allocated by `irp::alloc`.
    let Some(view) = (unsafe { DrvIrp::try_from_driver(irp) }) else {
        // Nothing is sent, so nothing will signal the event.
        // SAFETY: per the contract; `iosb` is writable.
        unsafe {
            iosb.write(IO_STATUS_BLOCK {
                Status: STATUS_INSUFFICIENT_RESOURCES,
                Information: 0,
            });
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    view.set_flags(
        IRP_NOCACHE | IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO | IRP_PRIORITY_HINT_NORMAL,
    );
    // SAFETY: caller guarantees `mdl` is a live locked `MDL`.
    let mdl_flags = unsafe { (*mdl).MdlFlags };
    // SAFETY: caller guarantees `mdl` is a live locked `MDL`.
    let mdl_start = unsafe { (*mdl).StartVa };
    // SAFETY: caller guarantees `mdl` is a live locked `MDL`.
    let mdl_offset = unsafe { (*mdl).ByteOffset };
    // SAFETY: caller guarantees `mdl` is a live locked `MDL`.
    let mdl_bytes = unsafe { (*mdl).ByteCount };
    let mdl_va = mdl_start
        .cast::<u8>()
        .wrapping_add(mdl_offset as usize)
        .cast::<c_void>();
    if major == IRP_MJ_READ && mdl_flags & MDL_IO_PAGE_READ != 0 {
        view.or_allocation_flags(IRP_ALLOCATION_PAGE_READ);
    }
    view.set_requestor_mode(crate::syscall::capture::PreviousMode::Kernel);
    view.bind_current_thread();
    let next = view
        .next_location()
        .expect("fresh paging IRP has a stack location");
    next.set_major_function(major);
    next.set_flags(sl_flags);
    next.set_parameters([u64::from(mdl_bytes), 0, offset.cast_unsigned(), 0]);
    // SAFETY: caller guarantees `mdl` stays live and locked until `event` is signalled.
    unsafe { view.set_mdl_address(mdl) };
    // SAFETY: caller guarantees `iosb` stays live until `event` is signalled.
    unsafe { view.set_user_iosb(iosb) };
    // SAFETY: caller guarantees `event` stays live until completion signals it.
    unsafe { view.set_user_event(event) };
    // SAFETY: `mdl_va` is the virtual address backing the live locked `mdl`.
    unsafe { view.set_user_buffer(mdl_va) };
    // SAFETY: caller guarantees `file` stays live until completion.
    unsafe { view.set_original_file_object(file) };
    // SAFETY: caller guarantees `file` stays live until completion.
    unsafe { next.set_file_raw(file) };
    // SAFETY: `device` and `view` are live and fully initialized for paging I/O dispatch.
    unsafe {
        irp::call_driver(
            device.as_ptr(),
            view.as_ptr(),
            &crate::kcore::seh::Guard::Nothing,
        )
    }
}

/// `IoPageReadEx` without its flags: read the MDL's pages from `file`
/// at `offset`. Returns what the file system's dispatch routine
/// returned.
///
/// # Safety
/// As [`send`].
pub(crate) unsafe fn page_read(
    file: *mut FILE_OBJECT,
    mdl: *mut MDL,
    offset: i64,
    event: *mut KEVENT,
    iosb: *mut IO_STATUS_BLOCK,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { send(IRP_MJ_READ, file, mdl, offset, event, iosb, 0) }
}
/// `IoSynchronousPageWriteEx`: write the MDL's pages to `file` at
/// `offset`; `sl_flags` go to the location's `Flags`.
///
/// # Safety
/// As [`send`].
pub(crate) unsafe fn synchronous_page_write(
    file: *mut FILE_OBJECT,
    mdl: *mut MDL,
    offset: i64,
    event: *mut KEVENT,
    iosb: *mut IO_STATUS_BLOCK,
    sl_flags: u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { send(IRP_MJ_WRITE, file, mdl, offset, event, iosb, sl_flags) }
}

/// [`IoPageRead`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iopageread):
/// exported paging read entry point.
///
/// # Safety
/// `file`, `mdl`, `offset`, `event`, and `iosb` must be valid for the duration
/// of the paging read.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoPageRead(
    file: *mut FILE_OBJECT,
    mdl: *mut MDL,
    offset: *const i64,
    event: *mut KEVENT,
    iosb: *mut IO_STATUS_BLOCK,
) -> NTSTATUS {
    // Windows masks bit 0 of `mdl` (internal high-priority flag).
    let raw_mdl = mdl.map_addr(|a| a & !1);
    // SAFETY: caller guarantees `offset` points to a readable `i64`.
    let off = unsafe { offset.read_unaligned() };
    // SAFETY: caller guarantees `file`, `raw_mdl`, `event`, and `iosb` stay valid until completion.
    unsafe { page_read(file, raw_mdl, off, event, iosb) }
}

/// [`IoSynchronousPageWrite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosynchronouspagewrite):
/// exported synchronous paging write entry point.
///
/// # Safety
/// `file`, `mdl`, `offset`, `event`, and `iosb` must be valid for the duration
/// of the paging write.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoSynchronousPageWrite(
    file: *mut FILE_OBJECT,
    mdl: *mut MDL,
    offset: *const i64,
    event: *mut KEVENT,
    iosb: *mut IO_STATUS_BLOCK,
) -> NTSTATUS {
    // SAFETY: caller guarantees `offset` points to a readable `i64`.
    let off = unsafe { offset.read_unaligned() };
    // SAFETY: caller guarantees `file`, `mdl`, `event`, and `iosb` stay valid until completion.
    unsafe { synchronous_page_write(file, mdl, off, event, iosb, 0) }
}
