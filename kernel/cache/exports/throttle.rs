//! WDK driver DDI exports extracted from `kernel/cache/throttle.rs`.

#![allow(non_snake_case)]

use super::super::DIRTY;
use super::super::lazy::schedule_scan;
use super::super::throttle::*;
use crate::kcore::seh::{self, Guard};
use core::ffi::c_void;
use nk_ntabi::io::FILE_OBJECT;

/// # Safety
/// `file` is a live file object. With `wait`, at `PASSIVE_LEVEL`.
#[deprecated(note = "NT export shim; interior code must call `cache::throttle::can_i_write`")]
pub(crate) unsafe extern "C" fn CcCanIWrite(
    _file: *mut FILE_OBJECT,
    bytes: u32,
    wait_for_it: u8,
    retrying: u8,
) -> u8 {
    u8::from(can_i_write(bytes, wait_for_it != 0, retrying != 0))
}

/// [`CcDeferWrite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccdeferwrite):
/// have `post(context1, context2)` called once a write of `bytes` may go
/// ahead: at once if it may now, or if the queue's entry cannot be had.
///
/// # Safety
/// `post` is the file system's routine, callable at `PASSIVE_LEVEL` with
/// the contexts.
pub(crate) unsafe extern "C" fn CcDeferWrite(
    _file: *mut FILE_OBJECT,
    post: usize,
    context1: *mut c_void,
    context2: *mut c_void,
    bytes: u32,
    retrying: u8,
) {
    let then = Then::Post {
        routine: post,
        context1: context1.addr(),
        context2: context2.addr(),
    };
    let e = super::super::alloc_in_pool(
        Deferred {
            next: core::ptr::null_mut(),
            pages: pages(bytes),
            then,
            pooled: true,
        },
        TAG_DEFERRED,
    );
    if e.is_null() {
        // SAFETY: per the contract.
        unsafe {
            seh::call(
                post,
                [context1.addr(), context2.addr(), 0, 0],
                &Guard::Nothing,
            )
        };
        return;
    }
    // SAFETY: `e` is a uniquely owned pool-allocated `Deferred` handed to the queue.
    unsafe { DIRTY.lock().deferred.insert(e, retrying != 0) };
    post_deferred();
    schedule_scan();
}
