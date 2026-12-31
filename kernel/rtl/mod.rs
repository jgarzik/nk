//! Runtime-library exports. The logic is in `lib/rtl`.

#![allow(non_snake_case)]

pub(crate) mod atom;
pub(crate) mod avl;
pub(crate) mod bitmap;
pub(crate) mod compress;
pub(crate) mod counted;
pub(crate) mod crt;
pub(crate) mod exports;
pub(crate) mod feature;
pub(crate) mod generic_table;
pub(crate) mod hashtable;
pub(crate) mod heap;
pub(crate) mod image;
pub(crate) mod name;
pub(crate) mod nls;
pub(crate) mod oem;
pub(crate) mod once;
pub(crate) mod persist;
pub(crate) mod prefix;
pub(crate) mod print;
pub(crate) mod range;
pub(crate) mod splay;
pub(crate) mod string;
pub(crate) mod syscalls;

use nk_ntabi::io::UNICODE_STRING;

/// The units of a caller's counted string, each read where it lies when
/// it is asked for: for a routine that may be handed user memory, where a
/// read can raise and what the routine has allocated would be lost.
///
/// # Safety
/// `us` must be null or point to a `UNICODE_STRING` whose buffer holds
/// `Length` bytes for as long as the result is used.
pub(crate) unsafe fn caller_units(us: *const UNICODE_STRING) -> impl Iterator<Item = u16> + Clone {
    let (buffer, length) = if us.is_null() {
        (core::ptr::null_mut(), 0)
    } else {
        // SAFETY: not null, so readable per the contract; perhaps unaligned.
        let header = unsafe { us.read_unaligned() };
        (header.Buffer, usize::from(header.Length) / 2)
    };
    let length = if buffer.is_null() { 0 } else { length };
    (0..length).map(move |at| {
        // SAFETY: `at` is within the `Length` bytes of the buffer.
        unsafe { buffer.wrapping_add(at).read_unaligned() }
    })
}

/// Copy a driver's counted string out of its memory.
///
/// # Safety
/// `us` must be null or point to a `UNICODE_STRING` whose buffer holds
/// `Length` bytes.
pub(crate) unsafe fn copy_unicode(us: *const UNICODE_STRING) -> alloc::vec::Vec<u16> {
    // SAFETY: per the contract.
    unsafe { caller_units(us) }.collect()
}

/// Copy a driver's counted string out of potentially user-mode memory at a
/// top-level export boundary (no uncovered outer thread RAII guards), freeing
/// the heap buffer if reading caller memory raises an SEH exception.
///
/// Returns `Err(NtError::new(STATUS_INSUFFICIENT_RESOURCES))` if the heap
/// reservation fails so callers never confuse out-of-memory with an empty
/// string.
///
/// # Safety
/// `us` must be null or point to a `UNICODE_STRING` whose buffer holds
/// `Length` bytes.
pub(crate) unsafe fn copy_unicode_guarded(
    us: *const UNICODE_STRING,
) -> Result<alloc::vec::Vec<u16>, nk_ntabi::status::NtError> {
    crate::kcore::seh::drop_on_unwind_preserving_user(
        core::cell::RefCell::new(alloc::vec::Vec::<u16>::new()),
        |cell| {
            // SAFETY: per the contract.
            let units = unsafe { caller_units(us) };
            let mut buf = cell.borrow_mut();
            let (len, _) = units.size_hint();
            if buf.try_reserve_exact(len).is_err() {
                return Err(nk_ntabi::status::NtError::new(
                    nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES,
                ));
            }
            for u in units {
                buf.push(u);
            }
            Ok(core::mem::take(&mut *buf))
        },
    )
}

/// The Windows version NK presents: 10.0, build 19045, the build its
/// reference machine runs.
pub(crate) const VERSION: (u32, u32, u32) = (10, 0, 19045);

/// The room `RtlDeriveCapabilitySidsFromName` clears in its callers'
/// buffers: a SID of nine and of ten sub-authorities.
const GROUP_SID_ROOM: usize = 0x2C;
const CAPABILITY_SID_ROOM: usize = 0x30;

/// Static NUL-terminated UTF-16 `C:\Windows` returned by [`RtlGetNtSystemRoot`].
static NT_SYSTEM_ROOT: [u16; 11] = [
    b'C' as u16,
    b':' as u16,
    b'\\' as u16,
    b'W' as u16,
    b'i' as u16,
    b'n' as u16,
    b'd' as u16,
    b'o' as u16,
    b'w' as u16,
    b's' as u16,
    0,
];
