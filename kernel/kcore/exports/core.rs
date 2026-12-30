//! WDK driver DDI exports extracted from `kernel/kcore/mod.rs`.

#![allow(non_snake_case)]

/// `KeInvalidateRangeAllCaches`: flush and invalidate CPU caches covering
/// `[base, base + length)` (imported by `cdd.dll`).
///
/// # Safety
/// `base` is null or readable for `length` bytes.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeInvalidateRangeAllCaches(
    base: *const core::ffi::c_void,
    length: u32,
) {
    if base.is_null() || length == 0 {
        return;
    }
    crate::arch::invalidate_cache_range(base.addr(), length as usize);
}

/// `KeInvalidateAllCaches`: invalidate CPU caches across every online processor
/// (imported by `dxgmms1.sys` and `dxgmms2.sys`). Returns `TRUE` (`1`).
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeInvalidateAllCaches() -> u8 {
    crate::arch::invalidate_all_caches();
    1
}

/// `KeSweepLocalCaches`: write back and invalidate the current processor's
/// caches (`ehstortcgdrv.sys`, `fvevol.sys`; driver-observed contract, see
/// `doc/BUGS.md`). Issues `wbinvd` on this processor only, at any IRQL;
/// `fvevol.sys` calls it at `HIGH_LEVEL` from its bugcheck callback with the
/// other processors stopped.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeSweepLocalCaches() {
    crate::arch::sweep_local_caches();
}
