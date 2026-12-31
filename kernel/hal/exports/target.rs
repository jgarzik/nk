//! WDK driver DDI exports extracted from `kernel/hal/target.rs`.

#![allow(non_snake_case)]

use super::super::platform;
use super::super::target::*;
use crate::arch::InterruptVectors;
use crate::kcore::smp;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_NOT_FOUND, STATUS_SUCCESS};

/// The routine drivers import. For the machine as a whole it says
/// whether messages can be delivered and that destinations are
/// physical. Asked about one processor, named by the identifier its
/// interrupt controller knows it by (`target`: its local APIC's on
/// x86-64; `acpi.sys` asks for each processor the firmware lists), it
/// says the same and gives the processor's number, or
/// `STATUS_NOT_FOUND` if no running processor has the identifier. Any
/// other kind of target is `STATUS_INVALID_PARAMETER` (physical-mode APIC
/// routing; unmeasured kernel-only contract, see `doc/BUGS.md`).
///
/// # Safety
/// `information` points to 24 writable bytes.
pub(crate) unsafe extern "C" fn HalGetInterruptTargetInformation(
    target_type: u32,
    target: u32,
    information: *mut INTERRUPT_TARGET_INFORMATION,
) -> NTSTATUS {
    if target_type != ANY && target_type != ONE_PROCESSOR {
        return STATUS_INVALID_PARAMETER;
    }
    let mut answer = INTERRUPT_TARGET_INFORMATION {
        TargetType: target_type,
        ProcessorNumber: 0,
        Flags: if InterruptVectors::MESSAGES {
            MESSAGES_SUPPORTED
        } else {
            0
        },
        Target: [0; 2],
        Format: PHYSICAL,
    };
    let mut status = STATUS_SUCCESS;
    if target_type == ONE_PROCESSOR {
        let index = platform::get()
            .cpus()
            .iter()
            .position(|cpu| cpu.hw_id == u64::from(target))
            .filter(|&index| smp::is_online(index));
        match index.and_then(|i| u32::try_from(i).ok()) {
            // NK's processors are all in group 0.
            Some(index) => answer.ProcessorNumber = index << 16,
            None => status = STATUS_NOT_FOUND,
        }
    }
    // SAFETY: the caller's. Windows fills in what it knows before it
    // looks for the processor.
    unsafe { information.write_unaligned(answer) };
    status
}
