//! The processor control region, as drivers see it.

use crate::arch;
use nk_ntabi::pcr::NATIVE as PCR;

/// The current thread object, found the way a driver's inlined
/// `KeGetCurrentThread()` finds it.
pub(crate) fn current_thread() -> *mut u8 {
    arch::current_thread()
}

/// The index of the processor running this code, read from where the
/// WDK's inlined `KeGetCurrentProcessorIndex()` reads it.
pub(crate) fn current_processor() -> u32 {
    let slot = arch::pcr().wrapping_add(PCR.number).cast::<u32>();
    // SAFETY: as in `current_thread`; the field is an aligned `u32` in the live PCR.
    unsafe { slot.read() }
}

#[cfg(feature = "selftest")]
/// Check the PCR fields a driver reads in line: self pointer, PRCB,
/// thread, processor number.
pub(crate) fn self_test() -> Result<(), &'static str> {
    let pcr = arch::pcr();
    if pcr.is_null() || !(pcr as usize).is_multiple_of(4096) {
        return Err("PCR self pointer is null or unaligned");
    }
    let prcb_slot = pcr.wrapping_add(PCR.current_prcb).cast::<*mut u8>();
    // SAFETY: `pcr` is the live page-aligned PCR; `CurrentPrcb` is an aligned pointer field.
    let prcb = unsafe { prcb_slot.read() };
    if prcb != pcr.wrapping_add(PCR.prcb) {
        return Err("KPCR.CurrentPrcb does not point at the embedded PRCB");
    }
    if current_thread().is_null() {
        return Err("current thread is null");
    }
    if current_processor() != 0 {
        return Err("the boot processor is not processor 0");
    }
    // Code built with older headers reads the number as one byte.
    let legacy_number = PCR.legacy_number.map(|at| {
        let slot = pcr.wrapping_add(at);
        // SAFETY: `pcr` is the live PCR and `at` is the valid one-byte `Number` offset.
        unsafe { slot.read() }
    });
    if legacy_number > Some(0) {
        return Err("the one-byte processor number is not 0");
    }
    Ok(())
}
