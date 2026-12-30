//! `HalGetInterruptTargetInformation`: how the machine's interrupt
//! controllers address processors, which a bus driver needs before it
//! composes message-signalled interrupts. Layout and responses are
//! driver-observed via `pci.sys` (see `doc/BUGS.md`).

#![allow(non_snake_case)]
#![cfg_attr(not(feature = "selftest"), deny(unsafe_code))]

/// What the routine fills in: 24 bytes.
#[repr(C)]
pub(crate) struct INTERRUPT_TARGET_INFORMATION {
    /// The kind of target asked about, as given.
    pub TargetType: u32,
    /// For one processor: its `PROCESSOR_NUMBER`, the group in the low
    /// half and the number within the group in the third byte.
    pub ProcessorNumber: u32,
    /// Bit 0: message-signalled interrupts can be delivered.
    pub Flags: u32,
    /// For one processor in a logical mode: its target in that mode.
    pub Target: [u32; 2],
    /// How interrupts name their destination.
    pub Format: u32,
}

const _: () = assert!(size_of::<INTERRUPT_TARGET_INFORMATION>() == 0x18);

/// `TargetType`: one processor, named by `target`.
pub(super) const ONE_PROCESSOR: u32 = 0;
/// `TargetType`: the machine as a whole.
pub(super) const ANY: u32 = 2;
/// `Flags`: messages are supported.
pub(super) const MESSAGES_SUPPORTED: u32 = 1;
/// `Format`: a destination is a processor's own identifier (physical
/// mode), which is how NK programs its controllers on both
/// architectures. Windows' other formats are its logical modes.
pub(super) const PHYSICAL: u32 = 1;

#[cfg(feature = "selftest")]
/// For the self-tests.
pub(crate) fn test() -> Result<(), &'static str> {
    use super::platform;
    use crate::arch::InterruptVectors;
    use crate::kcore::smp;
    use nk_ntabi::status::{STATUS_INVALID_PARAMETER, STATUS_NOT_FOUND, STATUS_SUCCESS};
    let mut information = INTERRUPT_TARGET_INFORMATION {
        TargetType: 9,
        ProcessorNumber: 9,
        Flags: 9,
        Target: [9; 2],
        Format: 9,
    };
    // SAFETY: a local of the routine's structure.
    let status =
        unsafe { super::exports::HalGetInterruptTargetInformation(ANY, 0, &raw mut information) };
    if status != STATUS_SUCCESS
        || information.TargetType != ANY
        || information.ProcessorNumber != 0
        || information.Target != [0; 2]
        || information.Format != PHYSICAL
        || (information.Flags == MESSAGES_SUPPORTED) != InterruptVectors::MESSAGES
    {
        return Err("the machine's interrupt targets were not described");
    }
    // SAFETY: as above.
    if unsafe { super::exports::HalGetInterruptTargetInformation(1, 0, &raw mut information) }
        != STATUS_INVALID_PARAMETER
    {
        return Err("a kind of target Windows refuses was not refused");
    }
    // Each running processor is found by its controller's identifier,
    // as `acpi.sys` asks; an identifier no processor has is not.
    let mut none = 0u64;
    for (index, cpu) in platform::get().cpus().iter().enumerate() {
        none = none.max(cpu.hw_id + 1);
        let Ok(id) = u32::try_from(cpu.hw_id) else {
            continue;
        };
        // SAFETY: as above.
        let status = unsafe {
            super::exports::HalGetInterruptTargetInformation(
                ONE_PROCESSOR,
                id,
                &raw mut information,
            )
        };
        let expected = if smp::is_online(index) {
            STATUS_SUCCESS
        } else {
            STATUS_NOT_FOUND
        };
        let index_u32 = u32::try_from(index).map_err(|_| "processor index overflow")?;
        if status != expected
            || information.TargetType != ONE_PROCESSOR
            || information.Format != PHYSICAL
            || information.Target != [0; 2]
            || (status == STATUS_SUCCESS && information.ProcessorNumber != index_u32 << 16)
        {
            return Err("a processor was not found by its controller's identifier");
        }
    }
    if let Ok(none) = u32::try_from(none) {
        // SAFETY: as above.
        if unsafe {
            super::exports::HalGetInterruptTargetInformation(
                ONE_PROCESSOR,
                none,
                &raw mut information,
            )
        } != STATUS_NOT_FOUND
        {
            return Err("a processor was found for an identifier none has");
        }
    }
    Ok(())
}
