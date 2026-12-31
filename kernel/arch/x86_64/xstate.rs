//! Extended processor state (x87, SSE, AVX via XSAVE/XRSTOR with FXSAVE fallback)
//! and CPUID feature discovery for `KUSER_SHARED_DATA`.

use crate::lib::kcore::BootOnce;
use core::sync::atomic::{AtomicU8, Ordering};
use nk_ntabi::ke::{SHARED_XSTATE, XSTATE_MASK_AVX, XSTATE_MASK_LEGACY, pf};
use nk_ntabi::seh::x64::{XSTATE_CONFIGURATION, XSTATE_FEATURE};

/// Maximum XSAVE area size NK supports (legacy 512 + header 64 + AVX YMMH 256 = 832;
/// 896 leaves 64 bytes of headroom, stays 64-byte aligned, and keeps
/// `OBJECT_BODY + size_of::<Thread>()` below `mm::pool::LARGE_MIN` with full
/// 16-entry lock-tracking stacks).
pub(crate) const MAX_AREA_SIZE: usize = 896;
/// Inline buffer size in `Thread` so any 16-byte-aligned field contains a
/// 64-byte-aligned `MAX_AREA_SIZE`-byte save area (a 16-byte-aligned pointer
/// needs at most 48 bytes to reach the next 64-byte boundary).
pub(crate) const AREA_BUF_SIZE: usize = MAX_AREA_SIZE + 48;

const INITIAL_FPCSR: u16 = 0x027F;
const INITIAL_MXCSR: u32 = 0x1F80;
const CR4_OSXSAVE: u64 = 1 << 18;

const FEAT_SMAP: u8 = 1 << 0;
const FEAT_SMEP: u8 = 1 << 1;
const FEAT_XSAVE: u8 = 1 << 2;
const FEAT_XSAVEOPT: u8 = 1 << 3;
const FEAT_AVX: u8 = 1 << 4;

/// Immutable CPU XSAVE/CPUID capability record discovered once on the BSP
/// during `detect_and_enable(true)`.
#[derive(Clone, Copy)]
struct XStateCaps {
    enabled_mask: u64,
    area_size: usize,
    avx_offset: u32,
    avx_size: u32,
    mxcsr_mask: u32,
    pf_mask: u64,
}

const DEFAULT_CAPS: XStateCaps = XStateCaps {
    enabled_mask: XSTATE_MASK_LEGACY,
    area_size: 512,
    avx_offset: 0,
    avx_size: 0,
    mxcsr_mask: 0xFFBF,
    pf_mask: 0,
};

static XSTATE_CAPS: BootOnce<XStateCaps> = BootOnce::new();

#[inline]
fn caps() -> &'static XStateCaps {
    XSTATE_CAPS.try_get().unwrap_or(&DEFAULT_CAPS)
}

/// Hardware-supported `MXCSR_MASK` probed from `FXSAVE` on the BSP (defaults to
/// `0xFFBF` if the CPU reports 0 per Intel SDM Vol. 1 §11.6.6). Preserves DAZ
/// (bit 6) on CPUs that support it while rejecting reserved bits.
#[inline]
pub(crate) fn mxcsr_mask() -> u32 {
    caps().mxcsr_mask
}

/// Packed CPU feature flags: bit 0 (`FEAT_SMAP`) is tested directly from
/// assembly entry stubs and user-copy leaves before executing `stac`/`clac`
/// so CPUs without SMAP never `#UD`.
#[unsafe(no_mangle)]
// ATOMIC(abi): read by x86_64 usercopy assembly stubs to gate stac/clac
pub(crate) static NK_SMAP_ENABLED: AtomicU8 = AtomicU8::new(0);

fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let (eax, ecx, edx): (u32, u32, u32);
    let ebx_full: u64;
    // SAFETY: `cpuid` is a side-effect-free processor query; `rbx` is saved and
    // restored in a scratch register because LLVM reserves `rbx` on x86-64.
    unsafe {
        core::arch::asm!(
            "mov {tmp}, rbx",
            "cpuid",
            "xchg {tmp}, rbx",
            tmp = out(reg) ebx_full,
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            out("edx") edx,
            options(nomem, nostack),
        );
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "cpuid writes a 32-bit value to EBX (zero-extended into the 64-bit scratch register)"
    )]
    let ebx = ebx_full as u32;
    (eax, ebx, ecx, edx)
}

fn enable_cr4_osxsave() {
    // SAFETY: setting `CR4.OSXSAVE` is valid once CPUID.1:ECX[26] reports XSAVE.
    unsafe {
        core::arch::asm!(
            "mov {t}, cr4",
            "or {t}, {bit}",
            "mov cr4, {t}",
            t = out(reg) _,
            bit = const CR4_OSXSAVE,
            options(nomem, nostack),
        );
    }
}

fn write_xcr0(mask: u64) {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "xsetbv takes the low 32 bits of XCR0 in EAX"
    )]
    let lo = mask as u32;
    // SAFETY: called only after `CR4.OSXSAVE` is enabled and `mask` has been
    // masked against CPUID.0Dh.0 supported bits with x87 (bit 0) set.
    unsafe {
        core::arch::asm!(
            "xsetbv",
            in("ecx") 0u32,
            in("eax") lo,
            in("edx") (mask >> 32) as u32,
            options(nomem, nostack),
        );
    }
}

fn probe_mxcsr_mask() -> u32 {
    #[repr(C, align(16))]
    struct FxArea([u8; 512]);
    let mut area = FxArea([0; 512]);
    // SAFETY: `CR4.OSFXSR` is enabled before `detect_and_enable` runs, and
    // `area` is 16-byte aligned and 512 bytes long.
    unsafe {
        core::arch::asm!(
            "fxsave64 [{p}]",
            p = in(reg) area.0.as_mut_ptr(),
            options(nostack),
        );
    }
    let mask = u32::from_le_bytes([area.0[28], area.0[29], area.0[30], area.0[31]]);
    if mask == 0 { 0xFFBF } else { mask }
}

/// Detect CPUID features and enable `CR4.OSXSAVE` / `XCR0` on this CPU.
/// Called during `cpu::init` on the BSP (`is_bsp == true`) and each AP.
pub(crate) fn detect_and_enable(is_bsp: bool) {
    if !is_bsp {
        if use_xsave() {
            enable_cr4_osxsave();
            write_xcr0(enabled_mask());
        }
        return;
    }

    let mxcsr_mask = probe_mxcsr_mask();

    let (max_leaf, _, _, _) = cpuid(0, 0);
    let (_, _, ecx1, edx1) = cpuid(1, 0);
    let (max_ext, _, _, _) = cpuid(0x8000_0000, 0);
    let ext_edx = if max_ext >= 0x8000_0001 {
        cpuid(0x8000_0001, 0).3
    } else {
        0
    };
    let ebx7 = if max_leaf >= 7 { cpuid(7, 0).1 } else { 0 };

    let smep = (ebx7 & (1 << 7)) != 0;
    let smap = (ebx7 & (1 << 20)) != 0;

    let has_xsave = (ecx1 & (1 << 26)) != 0;
    let cpu_avx = (ecx1 & (1 << 28)) != 0;
    let cpu_avx2 = (ebx7 & (1 << 5)) != 0;

    let mut enabled_mask = XSTATE_MASK_LEGACY;
    let mut area_size = 512usize;
    let mut use_xsave = false;
    let mut use_xsaveopt = false;
    let mut avx_offset = 0u32;
    let mut avx_size = 0u32;

    if has_xsave && max_leaf >= 0x0D {
        enable_cr4_osxsave();
        let (xcr0_lo, _, _, xcr0_hi) = cpuid(0x0D, 0);
        let supported = u64::from(xcr0_lo) | (u64::from(xcr0_hi) << 32);
        let mut desired = supported & XSTATE_MASK_LEGACY;
        if cpu_avx && (supported & XSTATE_MASK_AVX) != 0 {
            desired |= XSTATE_MASK_AVX;
        }
        if (desired & XSTATE_MASK_LEGACY) == XSTATE_MASK_LEGACY {
            write_xcr0(desired);
            let (_, cur_size, _, _) = cpuid(0x0D, 0);
            if (cur_size as usize) <= MAX_AREA_SIZE && cur_size >= 576 {
                enabled_mask = desired;
                area_size = cur_size as usize;
                use_xsave = true;
            } else {
                // Clamp to legacy components if hardware reports an oversized area.
                write_xcr0(XSTATE_MASK_LEGACY);
                let (_, legacy_size, _, _) = cpuid(0x0D, 0);
                if (legacy_size as usize) <= MAX_AREA_SIZE && legacy_size >= 576 {
                    enabled_mask = XSTATE_MASK_LEGACY;
                    area_size = legacy_size as usize;
                    use_xsave = true;
                }
            }
            if use_xsave {
                let (eax_sub1, _, _, _) = cpuid(0x0D, 1);
                use_xsaveopt = (eax_sub1 & 1) != 0;
                if (enabled_mask & XSTATE_MASK_AVX) != 0 {
                    let (sz, off, _, _) = cpuid(0x0D, 2);
                    avx_size = sz;
                    avx_offset = off;
                }
            }
        }
    }

    let mut pf_mask = 0u64;
    let mut set_pf = |idx: usize, cond: bool| {
        if cond {
            pf_mask |= 1u64 << idx;
        }
    };
    set_pf(pf::COMPARE_EXCHANGE_DOUBLE, (edx1 & (1 << 8)) != 0);
    set_pf(pf::MMX_INSTRUCTIONS_AVAILABLE, (edx1 & (1 << 23)) != 0);
    set_pf(pf::XMMI_INSTRUCTIONS_AVAILABLE, (edx1 & (1 << 25)) != 0);
    set_pf(pf::RDTSC_INSTRUCTION_AVAILABLE, (edx1 & (1 << 4)) != 0);
    set_pf(pf::PAE_ENABLED, (edx1 & (1 << 6)) != 0);
    set_pf(pf::XMMI64_INSTRUCTIONS_AVAILABLE, (edx1 & (1 << 26)) != 0);
    set_pf(pf::NX_ENABLED, (ext_edx & (1 << 20)) != 0);
    set_pf(pf::SSE3_INSTRUCTIONS_AVAILABLE, (ecx1 & (1 << 0)) != 0);
    set_pf(pf::COMPARE_EXCHANGE128, (ecx1 & (1 << 13)) != 0);
    set_pf(pf::XSAVE_ENABLED, use_xsave);
    set_pf(pf::FASTFAIL_AVAILABLE, true);
    set_pf(pf::RDTSCP_INSTRUCTION_AVAILABLE, (ext_edx & (1 << 27)) != 0);
    let avx_active = (enabled_mask & XSTATE_MASK_AVX) != 0;
    set_pf(pf::AVX_INSTRUCTIONS_AVAILABLE, avx_active);
    set_pf(pf::AVX2_INSTRUCTIONS_AVAILABLE, avx_active && cpu_avx2);

    // Publish full capability record before `NK_SMAP_ENABLED` (`Release`) so
    // APs and assembly stubs observe consistent capabilities.
    XSTATE_CAPS.init(XStateCaps {
        enabled_mask,
        area_size,
        avx_offset,
        avx_size,
        mxcsr_mask,
        pf_mask,
    });
    let mut feat = 0u8;
    if smap {
        feat |= FEAT_SMAP;
    }
    if smep {
        feat |= FEAT_SMEP;
    }
    if use_xsave {
        feat |= FEAT_XSAVE;
    }
    if use_xsaveopt {
        feat |= FEAT_XSAVEOPT;
    }
    if (enabled_mask & XSTATE_MASK_AVX) != 0 {
        feat |= FEAT_AVX;
    }
    NK_SMAP_ENABLED.store(feat, Ordering::Release);
}

/// Whether the CPU supports Supervisor Mode Execution Prevention (`CR4.SMEP`).
pub(crate) fn has_smep() -> bool {
    (NK_SMAP_ENABLED.load(Ordering::Acquire) & FEAT_SMEP) != 0
}

/// Whether the CPU supports Supervisor Mode Access Prevention (`CR4.SMAP`).
pub(crate) fn has_smap() -> bool {
    (NK_SMAP_ENABLED.load(Ordering::Acquire) & FEAT_SMAP) != 0
}

/// Bitmask of enabled XState features (`0x3` legacy, `0x7` with AVX).
pub(crate) fn enabled_mask() -> u64 {
    caps().enabled_mask
}

/// Byte size of the active XSAVE/FXSAVE save area.
pub(crate) fn area_size() -> usize {
    caps().area_size
}

/// Whether hardware `XSAVE`/`XRSTOR` is active (else `FXSAVE`/`FXRSTOR`).
pub(crate) fn use_xsave() -> bool {
    (NK_SMAP_ENABLED.load(Ordering::Acquire) & FEAT_XSAVE) != 0
}

/// 64-byte-aligned, [`MAX_AREA_SIZE`]-byte XSAVE/FXSAVE state buffer.
///
/// Guarantees both the 64-byte alignment required by `xsave64`/`xrstor64` (and
/// 16-byte alignment required by `fxsave64`/`fxrstor64`) and sufficient
/// capacity (`MAX_AREA_SIZE >= area_size()`). Because `bytes` is private and
/// only written via [`Self::init`], [`Self::save`], and [`Self::save_mask`],
/// every initialized `XSaveArea` holds a hardware-valid image that
/// [`Self::restore`] and [`Self::restore_mask`] can safely load.
#[repr(C, align(64))]
pub(crate) struct XSaveArea {
    bytes: [u8; MAX_AREA_SIZE],
}

impl XSaveArea {
    /// Zeroed save area ready for [`Self::save`] or [`Self::save_mask`].
    #[inline]
    pub(crate) const fn zeroed() -> Self {
        Self {
            bytes: [0u8; MAX_AREA_SIZE],
        }
    }

    /// Save all enabled extended processor state into `self`.
    #[inline]
    pub(crate) fn save(&mut self) {
        self.save_mask(enabled_mask());
    }

    /// Save the components in `mask` (clamped to [`enabled_mask()`]) into `self`.
    #[inline]
    pub(crate) fn save_mask(&mut self, mask: u64) {
        // Temporary stack/pool `XSaveArea` buffers may reuse a linear address
        // from a prior `XRSTOR` after being freshly zeroed; never use
        // `xsaveopt64` here because modified optimization would skip writing
        // unmodified non-init components and leave zeros in memory.
        // SAFETY: `self` is 64-byte aligned and `MAX_AREA_SIZE >= area_size()`.
        unsafe { save_mask_raw(self.bytes.as_mut_ptr(), mask, false) };
    }

    /// Restore all enabled extended processor state from `self`.
    #[inline]
    pub(crate) fn restore(&self) {
        self.restore_mask(enabled_mask());
    }

    /// Restore the components in `mask` (clamped to [`enabled_mask()`]) from `self`.
    #[inline]
    pub(crate) fn restore_mask(&self, mask: u64) {
        // SAFETY: `self` is 64-byte aligned and was populated by `save`/`save_mask`.
        unsafe { restore_mask_raw(self.bytes.as_ptr().cast_mut(), mask) };
    }
}

/// Align a buffer of length [`AREA_BUF_SIZE`] up to a 64-byte boundary.
pub(crate) fn align_area(buf: &crate::object::object::Opaque<[u8; AREA_BUF_SIZE]>) -> *mut u8 {
    let raw = buf.as_ptr().cast::<u8>();
    let addr = raw.addr();
    raw.with_addr((addr + 63) & !63)
}

/// Initialize a 64-byte-aligned thread save area to Windows x64 defaults.
///
/// # Safety
/// `area` is 64-byte aligned and points to at least [`MAX_AREA_SIZE`] writable bytes.
pub(crate) unsafe fn init_area(area: *mut u8) {
    // SAFETY: caller guarantees `area` is 64-byte aligned and writable for `MAX_AREA_SIZE` bytes.
    unsafe { core::ptr::write_bytes(area, 0, MAX_AREA_SIZE) };
    // SAFETY: offset 0 is 2-byte aligned inside the 64-byte-aligned `area`.
    unsafe { area.cast::<u16>().write(INITIAL_FPCSR) };
    let mxcsr_slot = area.wrapping_add(0x18).cast::<u32>();
    // SAFETY: offset 0x18 is 4-byte aligned inside `area`.
    unsafe { mxcsr_slot.write(INITIAL_MXCSR) };
    let mxcsr_mask_slot = area.wrapping_add(0x1C).cast::<u32>();
    let mxcsr_mask = caps().mxcsr_mask;
    // SAFETY: offset 0x1C is 4-byte aligned inside `area`.
    unsafe { mxcsr_mask_slot.write(mxcsr_mask) };
    if use_xsave() {
        // Mark legacy x87 + SSE present so XRSTOR loads our FCW/MXCSR and
        // zeroes any enabled extended components (e.g. AVX YMMH).
        let xstate_bv_slot = area.wrapping_add(0x200).cast::<u64>();
        // SAFETY: offset 0x200 is 8-byte aligned inside the XSAVE header of `area`.
        unsafe { xstate_bv_slot.write(XSTATE_MASK_LEGACY) };
    }
}

/// Save all enabled extended processor state into a thread's persistent `area`.
///
/// # Safety
/// `area` is 64-byte aligned, points to at least [`area_size()`] writable
/// bytes, and is a persistent per-thread save buffer whose contents remain
/// intact between [`restore`] and the next [`save`] (required by `xsaveopt64`
/// modified optimization per Intel SDM Vol. 1 §13.9).
pub(crate) unsafe fn save(area: *mut u8) {
    // SAFETY: per the contract.
    unsafe { save_mask_raw(area, enabled_mask(), true) };
}

/// Restore all enabled extended processor state from `area`.
///
/// # Safety
/// `area` is 64-byte aligned and holds a valid save image for [`enabled_mask()`].
pub(crate) unsafe fn restore(area: *mut u8) {
    // SAFETY: per the contract.
    unsafe { restore_mask_raw(area, enabled_mask()) };
}

/// Save the components in `mask` (clamped to [`enabled_mask()`]) into `area`.
///
/// # Safety
/// `area` is 64-byte aligned and points to at least [`area_size()`] writable
/// bytes. When `allow_opt` is `true`, `area` must be a persistent save buffer
/// whose contents were not cleared since the last [`restore`] at that address.
unsafe fn save_mask_raw(area: *mut u8, mask: u64, allow_opt: bool) {
    let rf = mask & enabled_mask();
    let feat = NK_SMAP_ENABLED.load(Ordering::Acquire);
    if (feat & FEAT_XSAVE) != 0 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "xsave64/xsaveopt64 takes the low 32 bits of the RFBM mask in EAX"
        )]
        let lo = rf as u32;
        if allow_opt && (feat & FEAT_XSAVEOPT) != 0 {
            // SAFETY: caller guarantees `area` is 64-byte aligned and writable
            // for `area_size()` bytes; `FEAT_XSAVEOPT` was verified via CPUID 0Dh.1.
            unsafe {
                core::arch::asm!(
                    "xsaveopt64 [{p}]",
                    p = in(reg) area,
                    in("eax") lo,
                    in("edx") (rf >> 32) as u32,
                    options(nostack),
                );
            }
        } else {
            // SAFETY: caller guarantees `area` is 64-byte aligned and writable
            // for `area_size()` bytes; `FEAT_XSAVE` implies `CR4.OSXSAVE` is set.
            unsafe {
                core::arch::asm!(
                    "xsave64 [{p}]",
                    p = in(reg) area,
                    in("eax") lo,
                    in("edx") (rf >> 32) as u32,
                    options(nostack),
                );
            }
        }
    } else {
        // SAFETY: caller guarantees `area` is 64-byte aligned and writable for at least 512 bytes.
        unsafe {
            core::arch::asm!(
                "fxsave64 [{p}]",
                p = in(reg) area,
                options(nostack),
            );
        }
    }
}

/// Restore the components in `mask` (clamped to [`enabled_mask()`]) from `area`.
///
/// # Safety
/// `area` is 64-byte aligned and holds a valid save image for `mask & enabled_mask()`.
unsafe fn restore_mask_raw(area: *mut u8, mask: u64) {
    let rf = mask & enabled_mask();
    if use_xsave() {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "xrstor64 takes the low 32 bits of the RFBM mask in EAX"
        )]
        let lo = rf as u32;
        // SAFETY: caller guarantees `area` is 64-byte aligned with a valid XSAVE image;
        // `use_xsave()` is only true when `CR4.OSXSAVE` is set.
        unsafe {
            core::arch::asm!(
                "xrstor64 [{p}]",
                p = in(reg) area,
                in("eax") lo,
                in("edx") (rf >> 32) as u32,
                options(nostack),
            );
        }
    } else {
        // SAFETY: caller guarantees `area` is 64-byte aligned with a valid FXSAVE image.
        unsafe {
            core::arch::asm!(
                "fxrstor64 [{p}]",
                p = in(reg) area,
                options(nostack),
            );
        }
    }
}

/// Captured/returned extended XState payload carried alongside `CONTEXT` when
/// `CONTEXT_XSTATE` is requested in `NtGetContextThread`/`NtSetContextThread`.
#[derive(Clone, Copy)]
pub(crate) struct ContextXState {
    mask: u64,
    avx: [u8; 256],
    has_avx_room: bool,
}

impl Default for ContextXState {
    fn default() -> Self {
        Self {
            mask: 0,
            avx: [0u8; 256],
            has_avx_room: false,
        }
    }
}

impl ContextXState {
    pub(crate) const fn new(mask: u64, has_avx_room: bool) -> Self {
        Self {
            mask,
            avx: [0u8; 256],
            has_avx_room,
        }
    }

    pub(crate) const fn mask(&self) -> u64 {
        self.mask
    }

    pub(crate) fn avx_bytes(&self) -> &[u8] {
        &self.avx
    }

    pub(crate) fn avx_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.avx
    }
}

/// Offset (relative to the start of the `CONTEXT_EX.XState` chunk, i.e.
/// `XSAVE_AREA_HEADER` at XSAVE offset 512) and byte size of the AVX `YMMH`
/// feature area when AVX is enabled on this CPU.
pub(crate) fn avx_chunk_bounds() -> Option<(usize, usize)> {
    let c = caps();
    if (c.enabled_mask & XSTATE_MASK_AVX) == 0 {
        return None;
    }
    let off = c.avx_offset as usize;
    let sz = c.avx_size as usize;
    if off < 576 || sz != 256 || off.saturating_add(sz) > MAX_AREA_SIZE {
        return None;
    }
    Some((off - 512, sz))
}

/// Return the oldest active `KeSaveExtendedProcessorState` save buffer on the
/// running thread that covers AVX (`XSTATE_MASK_AVX`), if any.
///
/// Must be called with interrupts disabled so no `KeRestoreExtendedProcessorState`
/// or APC can unlink or free the save area while it is inspected.
fn oldest_avx_save_area() -> Option<*mut XSaveArea> {
    let mut cur = crate::kcore::thread::xstate_save_head();
    let mut oldest: Option<*mut XSaveArea> = None;
    for _ in 0..64 {
        if cur.is_null() {
            break;
        }
        // SAFETY: `cur` is a live `XSTATE_SAVE` node on this thread's active chain
        // and interrupts are disabled.
        let node = unsafe { &*cur };
        let (prev, mask, buf) = (
            node.Prev,
            node.XStateContext.Mask,
            node.XStateContext.Buffer,
        );
        if (mask & XSTATE_MASK_AVX) != 0 && !buf.is_null() {
            oldest = Some(buf.cast::<XSaveArea>());
        }
        cur = prev;
    }
    oldest
}

/// Read the running thread's user-mode AVX `YMM0H..YMM15H` state into `out`.
///
/// When a driver has an active `KeSaveExtendedProcessorState(AVX)` save record
/// on this thread, reads from the oldest active AVX save area so the driver's
/// live YMM registers are never exposed as the thread's user-mode context.
pub(super) fn read_avx_ymmh(out: &mut ContextXState) {
    let wanted = out.mask & (enabled_mask() & !XSTATE_MASK_LEGACY);
    let Some((rel_off, sz)) = avx_chunk_bounds() else {
        out.mask = 0;
        out.avx = [0; 256];
        return;
    };
    if (wanted & XSTATE_MASK_AVX) == 0 || !out.has_avx_room {
        out.mask = 0;
        out.avx = [0; 256];
        return;
    }
    let _irq = crate::arch::InterruptsOff::new();
    let mut scratch = XSaveArea::zeroed();
    let area: &XSaveArea = if let Some(saved) = oldest_avx_save_area() {
        // SAFETY: `saved` is a live `XSaveArea` on this thread's active
        // `XSTATE_SAVE` chain and interrupts are disabled.
        unsafe { &*saved }
    } else {
        scratch.save_mask(XSTATE_MASK_AVX);
        &scratch
    };
    let xstate_bv = u64::from_le_bytes([
        area.bytes[512],
        area.bytes[513],
        area.bytes[514],
        area.bytes[515],
        area.bytes[516],
        area.bytes[517],
        area.bytes[518],
        area.bytes[519],
    ]);
    if (xstate_bv & XSTATE_MASK_AVX) != 0 {
        let start = 512 + rel_off;
        out.avx.copy_from_slice(&area.bytes[start..start + sz]);
        out.mask = XSTATE_MASK_AVX;
    } else {
        out.mask = 0;
        out.avx = [0; 256];
    }
}

/// Update the running thread's user-mode AVX `YMM0H..YMM15H` state from `from`
/// without altering x87, `MXCSR`, `XMM0..15`, or a driver's live AVX state.
pub(super) fn write_avx_ymmh(from: &ContextXState) {
    let Some((rel_off, sz)) = avx_chunk_bounds() else {
        return;
    };
    if !from.has_avx_room {
        return;
    }
    let _irq = crate::arch::InterruptsOff::new();
    if let Some(saved) = oldest_avx_save_area() {
        // SAFETY: `saved` is a live `XSaveArea` on this thread's active
        // `XSTATE_SAVE` chain and interrupts are disabled.
        let area = unsafe { &mut *saved };
        let mut xstate_bv = u64::from_le_bytes([
            area.bytes[512],
            area.bytes[513],
            area.bytes[514],
            area.bytes[515],
            area.bytes[516],
            area.bytes[517],
            area.bytes[518],
            area.bytes[519],
        ]);
        let start = 512 + rel_off;
        if (from.mask & XSTATE_MASK_AVX) != 0 {
            xstate_bv |= XSTATE_MASK_AVX;
            area.bytes[start..start + sz].copy_from_slice(&from.avx);
        } else {
            xstate_bv &= !XSTATE_MASK_AVX;
            area.bytes[start..start + sz].fill(0);
        }
        area.bytes[512..520].copy_from_slice(&xstate_bv.to_le_bytes());
        return;
    }
    let mut area = XSaveArea::zeroed();
    // Standard `XRSTOR` loads `MXCSR` from legacy offset `+0x18` whenever
    // `RFBM` includes SSE (bit 1) or AVX (bit 2) (Intel SDM Vol. 1 §13.8.2).
    // Seed `+0x18` with the live `MXCSR` so restoring AVX never zeroes it.
    let mut live_mxcsr = 0u32;
    // SAFETY: `stmxcsr` stores the current 32-bit `MXCSR` into `live_mxcsr`.
    unsafe {
        core::arch::asm!(
            "stmxcsr dword ptr [{p}]",
            p = in(reg) &raw mut live_mxcsr,
            options(nostack),
        );
    }
    area.bytes[0x18..0x1C].copy_from_slice(&live_mxcsr.to_le_bytes());
    if (from.mask & XSTATE_MASK_AVX) != 0 {
        area.bytes[512..520].copy_from_slice(&XSTATE_MASK_AVX.to_le_bytes());
        let start = 512 + rel_off;
        area.bytes[start..start + sz].copy_from_slice(&from.avx);
    }
    area.restore_mask(XSTATE_MASK_AVX);
}

/// Read the x87 state of the running thread's user mode into the x87 part of
/// `image`. The kernel does not use the x87 registers, so they still hold it.
pub(super) fn read_x87(image: &mut nk_ntabi::seh::x64::XSAVE_FORMAT) {
    // SAFETY: the image is 512 bytes and aligned to 16.
    unsafe {
        core::arch::asm!(
            "fxsave64 [{p}]",
            p = in(reg) core::ptr::from_mut(image),
            options(nostack),
        );
    }
}

/// Make the x87 part of `image` the running thread's x87 state.
pub(super) fn write_x87(image: &nk_ntabi::seh::x64::XSAVE_FORMAT) {
    // Everything but the x87 part stays as the kernel has it now.
    let mut now: nk_ntabi::seh::x64::XSAVE_FORMAT = nk_pod::zeroed();
    read_x87(&mut now);
    let (mxcsr, mask, xmm) = (now.MxCsr, now.MxCsr_Mask, now.XmmRegisters);
    now = *image;
    (now.MxCsr, now.MxCsr_Mask, now.XmmRegisters) = (mxcsr, mask, xmm);
    // SAFETY: the image is 512 bytes and aligned to 16, and its MXCSR is the
    // one in force, so no reserved bit of it is set.
    unsafe {
        core::arch::asm!(
            "fxrstor64 [{p}]",
            p = in(reg) &raw const now,
            options(nostack),
        );
    }
}

/// Populate `KUSER_SHARED_DATA.ProcessorFeatures` from detected CPUID features.
pub(crate) fn write_kusd_features(kusd: crate::kcore::kuser::KuserShared) {
    let mask = caps().pf_mask;
    for idx in 0..64 {
        kusd.write_processor_feature(idx, (mask >> idx) & 1 != 0);
    }
}

/// Populate `KUSER_SHARED_DATA.XState` (`XSTATE_CONFIGURATION`).
pub(crate) fn write_kusd_xstate(kusd: crate::kcore::kuser::KuserShared) {
    let enabled = enabled_mask();
    let size = u32::try_from(area_size()).unwrap_or(u32::MAX);
    let mut cfg = XSTATE_CONFIGURATION {
        EnabledFeatures: enabled,
        EnabledVolatileFeatures: enabled,
        Size: size,
        ControlFlags: u32::from((NK_SMAP_ENABLED.load(Ordering::Acquire) & FEAT_XSAVEOPT) != 0),
        Features: [XSTATE_FEATURE { Offset: 0, Size: 0 }; 64],
        EnabledSupervisorFeatures: 0,
        AlignedFeatures: 0,
        AllFeatureSize: size,
        AllFeatures: [0; 64],
        _pad_user_visible: 0,
        EnabledUserVisibleSupervisorFeatures: 0,
    };
    cfg.Features[0] = XSTATE_FEATURE {
        Offset: 0,
        Size: 160,
    };
    cfg.AllFeatures[0] = 160;
    cfg.Features[1] = XSTATE_FEATURE {
        Offset: 160,
        Size: 256,
    };
    cfg.AllFeatures[1] = 256;
    if (enabled & XSTATE_MASK_AVX) != 0 {
        let off = caps().avx_offset;
        let sz = caps().avx_size;
        cfg.Features[2] = XSTATE_FEATURE {
            Offset: off,
            Size: sz,
        };
        cfg.AllFeatures[2] = sz;
    }
    kusd.write_val::<SHARED_XSTATE, XSTATE_CONFIGURATION>(cfg);
}

#[cfg(feature = "selftest")]
/// Verify `KeSaveExtendedProcessorState` / `KeRestoreExtendedProcessorState`
/// and thread context-switch preservation of XMM/YMM extended state.
pub(crate) fn self_test() -> Result<(), &'static str> {
    use nk_ntabi::seh::x64::{XSTATE_CONTEXT, XSTATE_SAVE};

    let mask = enabled_mask();
    let mut save_rec = XSTATE_SAVE {
        Prev: core::ptr::null_mut(),
        Thread: core::ptr::null_mut(),
        Level: 0,
        _pad: [0; 7],
        XStateContext: XSTATE_CONTEXT {
            Mask: 0,
            Length: 0,
            Reserved1: 0,
            Area: core::ptr::null_mut(),
            Buffer: core::ptr::null_mut(),
        },
    };

    if (mask & XSTATE_MASK_AVX) != 0 {
        let pattern: [u64; 4] = [
            0x1122_3344_5566_7788,
            0x99AA_BBCC_DDEE_FF00,
            0xCAFE_BABE_DEAD_BEEF,
            0x0123_4567_89AB_CDEF,
        ];
        let clobber: [u64; 4] = [0xAAAA_AAAA_AAAA_AAAA; 4];
        let mut after_restore = [0u64; 4];
        let mut after_switch = [0u64; 4];

        fn avx_clobber_thread(arg: usize) {
            let val: [u64; 4] = [0x5555_5555_5555_5555; 4];
            // SAFETY: AVX is enabled in XCR0; clobbering `ymm6`/`ymm7` inside this
            // thread must not affect any other thread's saved `ymm6`.
            unsafe {
                core::arch::asm!(
                    "vmovdqu ymm6, [{p}]",
                    "vmovdqu ymm7, [{p}]",
                    p = in(reg) val.as_ptr(),
                    options(readonly, nostack),
                );
            }
            let _ = arg;
            // SAFETY: AVX is enabled in XCR0; clear upper YMM lanes before exit.
            unsafe {
                core::arch::asm!("vzeroupper", options(nomem, nostack));
            }
        }

        // SAFETY: `XSTATE_MASK_AVX` is enabled in `XCR0`, so `vmovdqu` on `ymm6`
        // is architecturally valid; `xmm6` is callee-saved and `nkkrnl` emits no
        // VEX instructions, so `ymm6` is preserved across Rust calls and context
        // switches via XSAVE/XRSTOR.
        unsafe {
            core::arch::asm!(
                "vmovdqu ymm6, [{p}]",
                p = in(reg) pattern.as_ptr(),
                options(readonly, nostack),
            );
        }
        // SAFETY: `save_rec` is a valid stack-allocated `XSTATE_SAVE` record.
        let status =
            unsafe { crate::kcore::exports::KeSaveExtendedProcessorState(mask, &raw mut save_rec) };
        if status != nk_ntabi::status::STATUS_SUCCESS {
            // SAFETY: AVX is enabled in XCR0; clear upper YMM lanes on error exit.
            unsafe { core::arch::asm!("vzeroupper", options(nomem, nostack)) };
            return Err("KeSaveExtendedProcessorState failed for enabled mask");
        }
        // SAFETY: AVX is enabled in XCR0; clobber `ymm6` to test restore.
        unsafe {
            core::arch::asm!(
                "vmovdqu ymm6, [{p}]",
                p = in(reg) clobber.as_ptr(),
                options(readonly, nostack),
            );
        }
        // SAFETY: `save_rec` was populated by the matching `KeSaveExtendedProcessorState` call above.
        unsafe { crate::kcore::exports::KeRestoreExtendedProcessorState(&raw mut save_rec) };
        // SAFETY: AVX is enabled in XCR0; read back `ymm6` into `after_restore`.
        unsafe {
            core::arch::asm!(
                "vmovdqu [{p}], ymm6",
                p = in(reg) after_restore.as_mut_ptr(),
                options(nostack),
            );
        }
        // Spawn a thread pinned to our current processor so it MUST
        // context-switch on this CPU, clobber `ymm6`, and switch back.
        let info = crate::kcore::pcr::current_group_info();
        let other = crate::kcore::thread::create_unstarted_unpublished_in_group(
            avx_clobber_thread,
            0,
            crate::kcore::thread::NORMAL_PRIORITY + 1,
            crate::lib::kcore::topology::GroupAffinity::single(
                u16::from(info.group),
                info.group_index,
            ),
        )?;
        crate::kcore::thread::Thread::publish_cid(&other);
        crate::kcore::thread::Thread::begin(&other);
        // SAFETY: `other` is a live referenced `KTHREAD` dispatcher object.
        let _ = unsafe { crate::kcore::wait::wait(Some(other.as_ptr().cast()), None) };
        drop(other);
        // SAFETY: AVX is enabled in XCR0; read back `ymm6` after context switch.
        unsafe {
            core::arch::asm!(
                "vmovdqu [{p}], ymm6",
                p = in(reg) after_switch.as_mut_ptr(),
                options(nostack),
            );
        }
        // SAFETY: AVX is enabled in XCR0; clear upper YMM lanes before returning.
        unsafe { core::arch::asm!("vzeroupper", options(nomem, nostack)) };
        if after_restore != pattern {
            return Err("KeRestoreExtendedProcessorState did not restore YMM6");
        }
        if after_switch != pattern {
            return Err("YMM6 did not survive context switch");
        }

        // Verify `write_avx_ymmh` preserves live `MXCSR` (both set and clear)
        // instead of letting `XRSTOR` zero it from an empty legacy header.
        let mut mxcsr_before = 0u32;
        // SAFETY: `stmxcsr` reads live `MXCSR`.
        unsafe {
            core::arch::asm!(
                "stmxcsr dword ptr [{p}]",
                p = in(reg) &raw mut mxcsr_before,
                options(nostack),
            );
        }
        let mut set_xs = ContextXState::new(XSTATE_MASK_AVX, true);
        set_xs.avx[96..104].copy_from_slice(&0x1234_5678_9ABC_DEF0u64.to_le_bytes());
        set_xs.avx[104..112].copy_from_slice(&0x0FED_CBA9_8765_4321u64.to_le_bytes());
        write_avx_ymmh(&set_xs);
        let mut mxcsr_after_set = 0u32;
        // SAFETY: `stmxcsr` reads live `MXCSR`.
        unsafe {
            core::arch::asm!(
                "stmxcsr dword ptr [{p}]",
                p = in(reg) &raw mut mxcsr_after_set,
                options(nostack),
            );
        }
        let clear_xs = ContextXState::new(0, true);
        write_avx_ymmh(&clear_xs);
        let mut mxcsr_after_clear = 0u32;
        // SAFETY: `stmxcsr` reads live `MXCSR`.
        unsafe {
            core::arch::asm!(
                "stmxcsr dword ptr [{p}]",
                p = in(reg) &raw mut mxcsr_after_clear,
                options(nostack),
            );
        }
        if mxcsr_after_set != mxcsr_before || mxcsr_after_clear != mxcsr_before {
            return Err("write_avx_ymmh altered live MXCSR");
        }

        // Verify `read_avx_ymmh` / `write_avx_ymmh` operate on the oldest
        // active `KeSaveExtendedProcessorState(AVX)` save record rather than
        // touching a driver's live YMM registers (including nested saves).
        let drv1_pat: [u64; 4] = [0xAAAA_AAAA_AAAA_AAAA; 4];
        let drv2_pat: [u64; 4] = [0xBBBB_BBBB_BBBB_BBBB; 4];
        let updated_hi: [u64; 2] = [0xCAFE_1111_2222_3333, 0xBABE_4444_5555_6666];
        let empty_save = || nk_ntabi::seh::x64::XSTATE_SAVE {
            Prev: core::ptr::null_mut(),
            Thread: core::ptr::null_mut(),
            Level: 0,
            _pad: [0; 7],
            XStateContext: nk_ntabi::seh::x64::XSTATE_CONTEXT {
                Mask: 0,
                Length: 0,
                Reserved1: 0,
                Area: core::ptr::null_mut(),
                Buffer: core::ptr::null_mut(),
            },
        };
        let mut outer_save = empty_save();
        let mut inner_save = empty_save();
        let mut live_during = [0u64; 4];
        let mut after_inner = [0u64; 4];
        let mut after_outer = [0u64; 4];
        // SAFETY: AVX is enabled in XCR0; load initial "user" pattern into `ymm6`.
        unsafe {
            core::arch::asm!(
                "vmovdqu ymm6, [{p}]",
                p = in(reg) pattern.as_ptr(),
                options(readonly, nostack),
            );
        }
        // SAFETY: `outer_save` is a valid stack-allocated `XSTATE_SAVE`.
        if unsafe {
            crate::kcore::exports::KeSaveExtendedProcessorState(
                XSTATE_MASK_AVX,
                &raw mut outer_save,
            )
        } != nk_ntabi::status::STATUS_SUCCESS
        {
            // SAFETY: AVX is enabled in XCR0.
            unsafe { core::arch::asm!("vzeroupper", options(nomem, nostack)) };
            return Err("outer KeSaveExtendedProcessorState(AVX) failed");
        }
        // SAFETY: driver 1 loads its own live `ymm6`.
        unsafe {
            core::arch::asm!(
                "vmovdqu ymm6, [{p}]",
                p = in(reg) drv1_pat.as_ptr(),
                options(readonly, nostack),
            );
        }
        // SAFETY: `inner_save` is a valid stack-allocated `XSTATE_SAVE`.
        if unsafe {
            crate::kcore::exports::KeSaveExtendedProcessorState(
                XSTATE_MASK_AVX,
                &raw mut inner_save,
            )
        } != nk_ntabi::status::STATUS_SUCCESS
        {
            // SAFETY: matching restore for `outer_save`.
            unsafe { crate::kcore::exports::KeRestoreExtendedProcessorState(&raw mut outer_save) };
            // SAFETY: AVX is enabled in XCR0.
            unsafe { core::arch::asm!("vzeroupper", options(nomem, nostack)) };
            return Err("inner KeSaveExtendedProcessorState(AVX) failed");
        }
        // SAFETY: nested driver 2 loads its own live `ymm6`.
        unsafe {
            core::arch::asm!(
                "vmovdqu ymm6, [{p}]",
                p = in(reg) drv2_pat.as_ptr(),
                options(readonly, nostack),
            );
        }
        let mut read_xs = ContextXState::new(XSTATE_MASK_AVX, true);
        read_avx_ymmh(&mut read_xs);
        let read_hi = [
            u64::from_le_bytes(read_xs.avx[96..104].try_into().expect("8-byte YMM6H low")),
            u64::from_le_bytes(read_xs.avx[104..112].try_into().expect("8-byte YMM6H high")),
        ];
        let mut write_xs = ContextXState::new(XSTATE_MASK_AVX, true);
        write_xs.avx[96..104].copy_from_slice(&updated_hi[0].to_le_bytes());
        write_xs.avx[104..112].copy_from_slice(&updated_hi[1].to_le_bytes());
        write_avx_ymmh(&write_xs);
        // SAFETY: AVX is enabled in XCR0; verify driver 2's live `ymm6` was untouched.
        unsafe {
            core::arch::asm!(
                "vmovdqu [{p}], ymm6",
                p = in(reg) live_during.as_mut_ptr(),
                options(nostack),
            );
        }
        // SAFETY: matching restore for `inner_save` (must restore driver 1's `ymm6`).
        unsafe { crate::kcore::exports::KeRestoreExtendedProcessorState(&raw mut inner_save) };
        // SAFETY: AVX is enabled in XCR0.
        unsafe {
            core::arch::asm!(
                "vmovdqu [{p}], ymm6",
                p = in(reg) after_inner.as_mut_ptr(),
                options(nostack),
            );
        }
        // SAFETY: matching restore for `outer_save` (must restore updated user `YMM6H`).
        unsafe { crate::kcore::exports::KeRestoreExtendedProcessorState(&raw mut outer_save) };
        // SAFETY: AVX is enabled in XCR0; read back `ymm6` then clear upper lanes.
        unsafe {
            core::arch::asm!(
                "vmovdqu [{p}], ymm6",
                "vzeroupper",
                p = in(reg) after_outer.as_mut_ptr(),
                options(nostack),
            );
        }
        if read_xs.mask != XSTATE_MASK_AVX || read_hi != [pattern[2], pattern[3]] {
            return Err("read_avx_ymmh did not read oldest active XSTATE_SAVE record");
        }
        if live_during != drv2_pat {
            return Err("write_avx_ymmh clobbered driver's live YMM6");
        }
        if after_inner[2..4] != drv1_pat[2..4] {
            return Err("write_avx_ymmh corrupted inner driver's saved YMM6H");
        }
        if after_outer[2..4] != updated_hi {
            return Err("KeRestoreExtendedProcessorState did not restore updated user YMM6H");
        }
    } else {
        // Legacy SSE-only fallback: verify save/restore preserves XMM6.
        let pattern: [u64; 2] = [0x1122_3344_5566_7788, 0xCAFE_BABE_DEAD_BEEF];
        let clobber: [u64; 2] = [0x5555_5555_5555_5555; 2];
        let mut after = [0u64; 2];
        // SAFETY: SSE2 is baseline on x86-64; load test pattern into callee-saved `xmm6`.
        unsafe {
            core::arch::asm!(
                "movdqu xmm6, [{p}]",
                p = in(reg) pattern.as_ptr(),
                options(readonly, nostack),
            );
        }
        // SAFETY: `save_rec` is a valid stack-allocated `XSTATE_SAVE` record.
        let status =
            unsafe { crate::kcore::exports::KeSaveExtendedProcessorState(mask, &raw mut save_rec) };
        if status != nk_ntabi::status::STATUS_SUCCESS {
            return Err("KeSaveExtendedProcessorState failed for legacy mask");
        }
        // SAFETY: SSE2 is baseline on x86-64; clobber `xmm6` to test restore.
        unsafe {
            core::arch::asm!(
                "movdqu xmm6, [{p}]",
                p = in(reg) clobber.as_ptr(),
                options(readonly, nostack),
            );
        }
        // SAFETY: `save_rec` was populated by the matching `KeSaveExtendedProcessorState` call above.
        unsafe { crate::kcore::exports::KeRestoreExtendedProcessorState(&raw mut save_rec) };
        // SAFETY: SSE2 is baseline on x86-64; read back `xmm6` into `after`.
        unsafe {
            core::arch::asm!(
                "movdqu [{p}], xmm6",
                p = in(reg) after.as_mut_ptr(),
                options(nostack),
            );
        }
        if after != pattern {
            return Err("KeRestoreExtendedProcessorState did not restore XMM6");
        }
    }
    Ok(())
}
