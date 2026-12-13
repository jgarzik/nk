//! `RtlGetPersistedStateLocation`: where a component keeps state that
//! must outlive a boot, after the state-separation redirection map.

pub(super) use core::sync::atomic::{AtomicBool, Ordering};
use nk_ntabi::status::*;

/// The redirection maps, by location type: registry keys, files.
pub(super) const MAPS: [&str; 2] = [
    "Machine\\System\\CurrentControlSet\\Control\\StateSeparation\\RedirectionMap\\Keys",
    "Machine\\System\\CurrentControlSet\\Control\\StateSeparation\\RedirectionMap\\Files",
];

/// The value a map's entry gives its target in, when the caller names
/// none.
pub(super) const TARGET: &str = "TargetNtPath";

/// Set once a map has been found absent: Windows looks no more after
/// that, for either type.
// ATOMIC(protocol(Lock-Free Publication and Claims)): one-shot negative cache for absent persisted-state map
pub(super) static NO_MAP: AtomicBool = AtomicBool::new(false);

/// The NUL-terminated string at `s`, without its NUL.
///
/// # Safety
/// `s` is a readable NUL-terminated string.
pub(super) unsafe fn wide(s: *const u16) -> Result<alloc::vec::Vec<u16>, NTSTATUS> {
    let mut out = alloc::vec::Vec::new();
    let mut at = s;
    loop {
        // SAFETY: caller guarantees `s` is a readable NUL-terminated UTF-16 string.
        let ch = unsafe { at.read_unaligned() };
        if ch == 0 {
            break;
        }
        crate::rt::try_push(&mut out, ch)?;
        at = at.wrapping_add(1);
    }
    Ok(out)
}

/// Copy `units` and a NUL into `target` if `length` bytes hold them;
/// say how many bytes that takes.
///
/// # Safety
/// `target` is writable for `length` bytes; `needed` is null or
/// writable.
pub(super) unsafe fn give(
    units: &[u16],
    target: *mut u16,
    length: u32,
    needed: *mut u32,
) -> NTSTATUS {
    let Some(bytes) = units
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_mul(2))
        .and_then(|b| u32::try_from(b).ok())
    else {
        return STATUS_BUFFER_OVERFLOW;
    };
    if !needed.is_null() {
        // SAFETY: caller guarantees non-null `needed` is writable.
        unsafe { needed.write_unaligned(bytes) };
    }
    if bytes > length {
        return STATUS_BUFFER_OVERFLOW;
    }
    for (i, &unit) in units.iter().chain(&[0]).enumerate() {
        // SAFETY: caller guarantees `target` is writable for `length >= bytes` bytes.
        unsafe { target.wrapping_add(i).write_unaligned(unit) };
    }
    STATUS_SUCCESS
}

/// `REG_SZ`.
pub(super) const REG_SZ: u32 = 1;

pub(super) fn flush_nv_fence() {
    // SeqCst: full-barrier ABI required by `RtlFlushNonVolatileMemory` / `RtlWriteNonVolatileMemory`.
    core::sync::atomic::fence(Ordering::SeqCst);
}
