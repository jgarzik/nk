//! WDK driver DDI exports extracted from `kernel/cache/mdl.rs`.

#![allow(non_snake_case)]

use super::super::cached;
use super::super::mdl::*;
use crate::kcore::seh::{self, Guard};
use nk_ntabi::io::{FAST_IO_MDL_READ_COMPLETE, FILE_OBJECT, MDL, fast_io_offset};

/// [`CcMdlReadComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccmdlreadcomplete):
/// the caller is done with a read's pages: through the file system's
/// `MdlReadComplete` if it has one, else directly.
///
/// # Safety
/// `file` is the file object `chain` was read through.
pub(crate) unsafe extern "C" fn CcMdlReadComplete(file: *mut FILE_OBJECT, chain: *mut MDL) {
    // SAFETY: `file` is a live `FILE_OBJECT` from `CcMdlReadComplete`.
    let fast = unsafe { fast_io(file, fast_io_offset(FAST_IO_MDL_READ_COMPLETE)) };
    if let Some((routine, device)) = fast {
        // SAFETY: `routine` is the file system's `MdlReadComplete` fast-I/O entry.
        let handled = unsafe {
            seh::call(
                routine,
                [file.addr(), chain.addr(), device, 0],
                &Guard::Nothing,
            )
        };
        if (handled & 0xff) != 0 {
            return;
        }
    }
    // SAFETY: `chain` came from `CcMdlRead`.
    unsafe { mdl_read_complete2(chain) };
}

/// [`CcMdlWriteAbort`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccmdlwriteabort):
/// the caller gives a prepared write up: its pages are let go and
/// nothing is marked dirty.
///
/// # Safety
/// `chain` came from `CcPrepareMdlWrite` on `file`.
pub(crate) unsafe extern "C" fn CcMdlWriteAbort(file: *mut FILE_OBJECT, chain: *mut MDL) {
    // SAFETY: `file` is a live cached `FILE_OBJECT` from `CcMdlWriteAbort`.
    let scm = unsafe { cached(file, "CcMdlWriteAbort") };
    // SAFETY: `chain` came from `CcPrepareMdlWrite` on `file`.
    unsafe { release_chain(chain) };
    close_write(scm);
}
