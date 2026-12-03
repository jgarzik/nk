//! `NtQuerySystemInformationEx`: the questions about the system that
//! come with an input. Answered: the NUMA node and the processor group
//! of `SystemLogicalProcessorAndGroupInformation`, and whether
//! interrupts are steered (`nk_ex::sysinfo_ex`). Any other class, and
//! the parts of these two NK does not have, stop the system naming
//! what was asked.

#![allow(non_snake_case)]
#![deny(unsafe_code)]

use crate::ke::smp;
use crate::svc::capture::{self, CallerInBuf, CallerOut, CallerOutBuf};
use nk_ex::sysinfo_ex::{self as rules, Answer, Relationship};
use nk_ntabi::status::{
    NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS,
};
use nk_ntabi::sysinfo::{
    GROUP_RELATIONSHIP_ENTRY, NUMA_NODE_RELATIONSHIP_ENTRY,
    SYSTEM_INTERRUPT_STEERING_INFORMATION_CLASS, SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT,
    SYSTEM_LOGICAL_PROCESSOR_AND_GROUP_INFORMATION_CLASS,
};

/// [`NtQuerySystemInformationEx`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation)
/// (undocumented in this form), which drivers import under this name
/// and as `ZwQuerySystemInformationEx`: for a caller in kernel mode
/// the two do the same.
///
/// | Class | Answer |
/// | --- | --- |
/// | 107, `SystemLogicalProcessorAndGroupInformation` | for the relationship in the input: the NUMA node (1) or the group (4), one entry: NK has one of each, holding every running processor. A buffer too short for the entry is `STATUS_INFO_LENGTH_MISMATCH` with the length needed, which is how a caller asks for it |
/// | 180, `SystemInterruptSteeringInformation` | whether the interrupts of the controller are steered between processors: no |
///
/// No input, or one of no length, is `STATUS_INVALID_PARAMETER`
/// whatever the class.
pub fn query_system_information_ex(
    class: u32,
    input: CallerInBuf,
    input_length: u32,
    output: CallerOutBuf,
    output_length: u32,
    return_length: CallerOut<u32>,
) -> NTSTATUS {
    let mode = input.mode();
    if let Err(status) = rules::has_input(input.is_null(), input_length) {
        return status;
    }
    let report = |length: u32| -> Result<(), NTSTATUS> { return_length.write_opt(length) };
    let failed = |status: NTSTATUS, length: Option<u32>| -> NTSTATUS {
        if let Some(length) = length
            && let Err(err) = report(length)
        {
            return err;
        }
        status
    };
    match class {
        SYSTEM_LOGICAL_PROCESSOR_AND_GROUP_INFORMATION_CLASS => {
            let relationship = if input_length >= 4 {
                match input.read::<u32>() {
                    Ok(v) => Some(v),
                    Err(status) => return status,
                }
            } else {
                None
            };
            match rules::relationship(relationship, input_length, smp::online(), output_length) {
                Answer::Status(status, length) => failed(status, length),
                Answer::Written(entry) => {
                    let write = match entry {
                        Relationship::NumaNode(e) => {
                            output.write::<NUMA_NODE_RELATIONSHIP_ENTRY>(e)
                        }
                        Relationship::Group(e) => output.write::<GROUP_RELATIONSHIP_ENTRY>(e),
                    };
                    if let Err(status) = write {
                        return status;
                    }
                    if let Err(status) = report(entry.length()) {
                        return status;
                    }
                    STATUS_SUCCESS
                }
                Answer::NotImplemented if capture::is_user(mode) => STATUS_NOT_IMPLEMENTED,
                Answer::NotImplemented => crate::kd::bugcheck(format_args!(
                    "NtQuerySystemInformationEx: NK does not implement processor relationship {}",
                    relationship.unwrap_or(0)
                )),
            }
        }
        // `SystemNodeDistanceInformation` (121): input is a `USHORT` NUMA node
        // number; output is one `ULONG` SLIT distance per node (10 = local).
        121 => {
            if input_length < 2 {
                return failed(STATUS_INFO_LENGTH_MISMATCH, Some(2));
            }
            let node = match input.read::<u16>() {
                Ok(v) => v,
                Err(status) => return status,
            };
            let highest = crate::ke::smp::KeQueryHighestNodeNumber();
            if node > highest {
                return STATUS_INVALID_PARAMETER;
            }
            let needed = (u32::from(highest) + 1) * 4;
            if output_length < needed {
                return failed(STATUS_INFO_LENGTH_MISMATCH, Some(needed));
            }
            if let Err(status) = output.write::<u32>(10u32) {
                return status;
            }
            if let Err(status) = report(needed) {
                return status;
            }
            STATUS_SUCCESS
        }
        // `SystemSupportedProcessorArchitectures` (181): returns a 0-terminated
        // array of `SYSTEM_SUPPORTED_PROCESSOR_ARCHITECTURES_INFORMATION` (`u32`).
        // NK supports only its native architecture (no WoW64 guest layer).
        181 => {
            if input_length < 8 {
                return failed(STATUS_INFO_LENGTH_MISMATCH, Some(8));
            }
            const NEEDED: u32 = 8;
            if output_length < NEEDED {
                return failed(STATUS_BUFFER_TOO_SMALL, Some(NEEDED));
            }
            // Bits: low 16 = IMAGE_FILE_MACHINE_*, bit 16 = KernelMode,
            // bit 17 = UserMode, bit 18 = Native, bit 19 = Process.
            let native_entry: u32 = 0x000F_0000 | u32::from(crate::arch::IMAGE_FILE_MACHINE);
            let entries: [u32; 2] = [native_entry, 0];
            if let Err(status) = output.write(entries) {
                return status;
            }
            if let Err(status) = report(NEEDED) {
                return status;
            }
            STATUS_SUCCESS
        }
        SYSTEM_INTERRUPT_STEERING_INFORMATION_CLASS => {
            let whole =
                input_length as usize >= size_of::<SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT>();
            let question = if whole {
                match input.read::<SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT>() {
                    Ok(v) => Some(v),
                    Err(status) => return status,
                }
            } else {
                None
            };
            match rules::interrupt_steering(question.as_ref(), input_length, output_length) {
                Answer::Status(status, length) => failed(status, length),
                Answer::Written(steered) => {
                    if let Err(status) = output.write::<u32>(steered) {
                        return status;
                    }
                    if let Err(status) = report(4) {
                        return status;
                    }
                    STATUS_SUCCESS
                }
                Answer::NotImplemented if crate::svc::capture::is_user(mode) => {
                    STATUS_NOT_IMPLEMENTED
                }
                Answer::NotImplemented => crate::kd::bugcheck(format_args!(
                    "NtQuerySystemInformationEx: NK does not implement the steering mode of one interrupt (GSIV {:#x})",
                    question.map_or(0, |q| q.Gsiv)
                )),
            }
        }
        _ if capture::is_user(mode) => STATUS_INVALID_INFO_CLASS,
        _ => crate::kd::bugcheck(format_args!(
            "NtQuerySystemInformationEx: NK does not implement information class {class}"
        )),
    }
}

#[allow(unused_imports)]
pub use crate::svc::nt::NtQuerySystemInformationEx;
