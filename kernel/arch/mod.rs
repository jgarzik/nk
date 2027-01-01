//! Architecture layer. Generic code calls the names re-exported here; no
//! `cfg(target_arch)` appears outside this directory.

#[cfg(target_arch = "x86_64")]
#[path = "x86_64/mod.rs"]
mod imp;

#[cfg(target_arch = "aarch64")]
#[path = "aarch64/mod.rs"]
mod imp;

pub(crate) use imp::*;
pub(crate) mod syscalls;

#[cfg(target_arch = "x86_64")]
type IrqState = bool;

#[cfg(target_arch = "aarch64")]
type IrqState = u64;

/// Non-`Copy` witness token proving local processor interrupts were masked by
/// [`interrupts_off`] on this processor.
///
/// Consumed by [`interrupts_restore`] or [`wait_for_interrupt`] so safe code
/// can never forge an unmasking flag or re-enable interrupts inside a region
/// that entered with interrupts already disabled.
#[must_use = "discarding IrqMask leaves local interrupts masked"]
pub(crate) struct IrqMask {
    saved: IrqState,
    _not_send: core::marker::PhantomData<*mut ()>,
}

/// Mask local processor interrupts and return a one-shot [`IrqMask`] witness
/// holding the prior enable state for [`interrupts_restore`] or
/// [`wait_for_interrupt`].
#[inline]
pub(crate) fn interrupts_off() -> IrqMask {
    IrqMask {
        saved: imp::interrupts_off_raw(),
        _not_send: core::marker::PhantomData,
    }
}

/// Restore the local interrupt mask state witnessed by `mask`.
#[inline]
pub(crate) fn interrupts_restore(mask: IrqMask) {
    imp::interrupts_restore_raw(mask.saved);
}

/// Atomically wait for an interrupt and restore the prior interrupt state
/// witnessed by `mask` without a race window. If interrupts were already
/// masked before [`interrupts_off`], leaves them masked and returns without
/// unmasking.
#[inline]
pub(crate) fn wait_for_interrupt(mask: IrqMask) {
    imp::wait_for_interrupt_raw(mask.saved);
}

/// RAII guard masking local processor interrupts (`cli` / `daifset #2`) until
/// dropped. `!Send` so interrupts are always restored on the same
/// processor in LIFO order.
#[must_use = "dropping InterruptsOff immediately restores the prior interrupt state"]
pub(crate) struct InterruptsOff {
    saved: IrqState,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl InterruptsOff {
    /// Mask local processor interrupts and save the previous enable state.
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            saved: imp::interrupts_off_raw(),
            _not_send: core::marker::PhantomData,
        }
    }

    /// True if local interrupts were enabled before this guard masked them.
    #[inline]
    pub(crate) fn were_enabled(&self) -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            self.saved
        }
        #[cfg(target_arch = "aarch64")]
        {
            self.saved & (1 << 7) == 0
        }
    }
}

impl Drop for InterruptsOff {
    #[inline]
    fn drop(&mut self) {
        imp::interrupts_restore_raw(self.saved);
    }
}

/// Run `f` with local hardware interrupts enabled, then restore the caller's
/// prior interrupt mask state (including re-masking if interrupts were disabled
/// on entry).
#[inline]
pub(crate) fn with_interrupts_enabled<R>(f: impl FnOnce() -> R) -> R {
    imp::with_interrupts_enabled_raw(f)
}

/// Saved SMAP (x86-64 `RFLAGS.AC`) or PAN (arm64 `PSTATE.PAN`) and entry IRQL
/// state across an armed driver-to-NK export boundary.
///
/// Deliberately non-`Drop` so generated export thunks own zero Rust destructors
/// across potential SEH unwinds (`doc/BOUNDARIES.md` Rule 5): if a driver unwinds
/// out of an export, `nk_restore_context` restores the driver frame's `AC`/`PAN`
/// bit directly from its captured `CONTEXT`.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub(crate) struct SmapSaved(u8);

impl SmapSaved {
    const WAS_OPEN: u8 = 1 << 0;
    const ENTERED_AT_DISPATCH: u8 = 1 << 1;

    #[inline(always)]
    pub(super) const fn new(was_open: bool, entered_at_dispatch: bool) -> Self {
        let open = if was_open { Self::WAS_OPEN } else { 0 };
        let dispatch = if entered_at_dispatch {
            Self::ENTERED_AT_DISPATCH
        } else {
            0
        };
        Self(open | dispatch)
    }

    #[inline(always)]
    pub(super) const fn was_open(self) -> bool {
        (self.0 & Self::WAS_OPEN) != 0
    }

    #[inline(always)]
    pub(super) const fn entered_at_dispatch(self) -> bool {
        (self.0 & Self::ENTERED_AT_DISPATCH) != 0
    }
}

/// Typed physical root page-table capability (`CR3` on x86-64, `TTBR0_EL1` on
/// arm64).
///
/// Only `kernel/arch` (from `SYSTEM_CR3`/`LOW_ROOT` or hardware registers) and
/// `kernel/mm::space` (from a freshly allocated `OwnedFrame`) may mint a
/// `PageTableRoot`, so callers outside memory management cannot pass an
/// arbitrary integer to [`switch_address_space`], [`copy_kernel_half`], or
/// [`set_session_pdpt`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct PageTableRoot(crate::lib::memory::Pa);

impl PageTableRoot {
    /// Mint a root capability from an architecture-verified non-zero,
    /// page-aligned root page-table physical address.
    #[inline]
    pub(super) const fn from_arch_phys(pa: crate::lib::memory::Pa) -> Self {
        Self(pa)
    }

    /// Mint a root capability from a freshly allocated, zeroed page-table
    /// frame owned by `kernel/mm::space`.
    #[inline]
    pub(crate) fn from_owned_frame(frame: &crate::memory::OwnedFrame) -> Self {
        Self(frame.pa())
    }

    /// Physical address of the root page-table frame (page-aligned, non-zero).
    #[inline]
    pub(crate) const fn pa(self) -> crate::lib::memory::Pa {
        self.0
    }
}

/// Single source of truth for exported routines entered through
/// `nk_with_caller_context` across all architectures.
///
/// Each entry `(entry, target, (args...) -> ret)` is expanded by each
/// architecture's `seh.rs` into both its assembly trampoline and its
/// `unsafe extern "C"` declaration so stub symbols, target symbols, and ABI
/// signatures cannot drift across x86-64 and aarch64.
macro_rules! for_each_caller_context_export {
    ($cb:ident) => {
        $cb! {
            (nk_entry_ExRaiseStatus, nk_raise_status, (status: i32) -> ()),
            (nk_entry_ExRaiseAccessViolation, nk_raise_access_violation, () -> ()),
            (nk_entry_ExRaiseDatatypeMisalignment, nk_raise_datatype_misalignment, () -> ()),
            (nk_entry_RtlRaiseException, nk_rtl_raise_exception, (record: *const nk_ntabi::seh::EXCEPTION_RECORD) -> ()),
            (nk_entry_MmProbeAndLockPages, nk_probe_and_lock_pages, (mdl: *mut core::ffi::c_void, access_mode: nk_ntabi::io::KPROCESSOR_MODE, operation: u32) -> ()),
            (nk_entry_FsRtlInitializeLargeMcb, nk_fsrtl_initialize_large_mcb, (mcb: *mut core::ffi::c_void, pool_type: u32) -> ()),
            (nk_entry_FsRtlAddLargeMcbEntry, nk_fsrtl_add_large_mcb_entry, (mcb: *mut core::ffi::c_void, vbn: i64, lbn: i64, count: i64) -> u8),
            (nk_entry_FsRtlRemoveLargeMcbEntry, nk_fsrtl_remove_large_mcb_entry, (mcb: *mut core::ffi::c_void, vbn: i64, count: i64) -> ()),
            (nk_entry_FsRtlTruncateLargeMcb, nk_fsrtl_truncate_large_mcb, (mcb: *mut core::ffi::c_void, vbn: i64) -> ()),
            (nk_entry_CcInitializeCacheMap, nk_cc_initialize_cache_map, (file: *mut nk_ntabi::io::FILE_OBJECT, sizes: *const core::ffi::c_void, pin_access: u8, callbacks: *const core::ffi::c_void, context: *mut core::ffi::c_void) -> ()),
            (nk_entry_CcMapData, nk_cc_map_data, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, length: u32, flags: u32, bcb: *mut *mut core::ffi::c_void, buffer: *mut *mut core::ffi::c_void) -> u8),
            (nk_entry_CcPinRead, nk_cc_pin_read, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, length: u32, flags: u32, bcb: *mut *mut core::ffi::c_void, buffer: *mut *mut core::ffi::c_void) -> u8),
            (nk_entry_CcPinMappedData, nk_cc_pin_mapped_data, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, length: u32, flags: u32, bcb: *mut *mut core::ffi::c_void) -> u8),
            (nk_entry_CcPreparePinWrite, nk_cc_prepare_pin_write, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, length: u32, zero: u8, flags: u32, bcb: *mut *mut core::ffi::c_void, buffer: *mut *mut core::ffi::c_void) -> u8),
            (nk_entry_CcCopyRead, nk_cc_copy_read_ex, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, length: u32, wait: u8, buffer: *mut core::ffi::c_void, iosb: *mut core::ffi::c_void) -> u8),
            (nk_entry_CcCopyReadEx, nk_cc_copy_read_ex, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, length: u32, wait: u8, buffer: *mut core::ffi::c_void, iosb: *mut core::ffi::c_void, thread: *mut core::ffi::c_void) -> u8),
            (nk_entry_CcCopyWrite, nk_cc_copy_write_ex, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, length: u32, wait: u8, buffer: *const core::ffi::c_void) -> u8),
            (nk_entry_CcCopyWriteEx, nk_cc_copy_write_ex, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, length: u32, wait: u8, buffer: *const core::ffi::c_void, thread: *mut core::ffi::c_void) -> u8),
            (nk_entry_CcFastCopyRead, nk_cc_fast_copy_read, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: u32, length: u32, page_count: u32, buffer: *mut core::ffi::c_void, iosb: *mut core::ffi::c_void) -> ()),
            (nk_entry_CcFastCopyWrite, nk_cc_fast_copy_write, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: u32, length: u32, buffer: *const core::ffi::c_void) -> ()),
            (nk_entry_CcSetFileSizes, nk_cc_set_file_sizes, (file: *mut nk_ntabi::io::FILE_OBJECT, sizes: *const core::ffi::c_void) -> ()),
            (nk_entry_CcZeroData, nk_cc_zero_data, (file: *mut nk_ntabi::io::FILE_OBJECT, start: *const i64, end: *const i64, wait: u8) -> u8),
            (nk_entry_CcMdlRead, nk_cc_mdl_read, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, length: u32, chain: *mut *mut core::ffi::c_void, iosb: *mut core::ffi::c_void) -> ()),
            (nk_entry_CcPrepareMdlWrite, nk_cc_prepare_mdl_write, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, length: u32, chain: *mut *mut core::ffi::c_void, iosb: *mut core::ffi::c_void) -> ()),
            (nk_entry_CcMdlWriteComplete, nk_cc_mdl_write_complete, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, chain: *mut core::ffi::c_void) -> ()),
            (nk_entry_FsRtlMdlWriteCompleteDev, nk_fsrtl_mdl_write_complete_dev, (file: *mut nk_ntabi::io::FILE_OBJECT, offset: *const i64, chain: *mut core::ffi::c_void, device: *mut nk_ntabi::io::DEVICE_OBJECT) -> u8),
        }
    };
}
pub(super) use for_each_caller_context_export;
