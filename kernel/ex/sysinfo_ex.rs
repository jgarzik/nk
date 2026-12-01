//! `NtQuerySystemInformationEx`: the questions about the system that
//! come with an input. Answered: the NUMA node and the processor group
//! of `SystemLogicalProcessorAndGroupInformation`, and whether
//! interrupts are steered (`nk_ex::sysinfo_ex`). Any other class, and
//! the parts of these two NK does not have, stop the system naming
//! what was asked.

#![allow(non_snake_case)]

use crate::ke::smp;
use core::ffi::c_void;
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
///
/// # Safety
/// `input` is readable for `input_length` bytes and `output` writable
/// for `output_length`; `return_length` is null or writable.
pub unsafe extern "C" fn NtQuerySystemInformationEx(
    class: u32,
    input: *const c_void,
    input_length: u32,
    output: *mut c_void,
    output_length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if let Err(status) = rules::has_input(input.is_null(), input_length) {
        return status;
    }
    let report = |length: u32| -> Result<(), NTSTATUS> {
        if !return_length.is_null() {
            // SAFETY: per the contract; fault-protected for `UserMode`.
            unsafe { crate::svc::capture::write(return_length, length, mode) }?;
        }
        Ok(())
    };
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
                // SAFETY: per the contract; fault-protected for `UserMode`.
                match unsafe { crate::svc::capture::read(input.cast::<u32>(), mode) } {
                    Ok(v) => Some(v),
                    Err(status) => return status,
                }
            } else {
                None
            };
            match rules::relationship(relationship, input_length, smp::online(), output_length) {
                Answer::Status(status, length) => failed(status, length),
                Answer::Written(entry) => {
                    // SAFETY: per the contract; fault-protected for `UserMode`.
                    let write = unsafe {
                        match entry {
                            Relationship::NumaNode(e) => crate::svc::capture::write(
                                output.cast::<NUMA_NODE_RELATIONSHIP_ENTRY>(),
                                e,
                                mode,
                            ),
                            Relationship::Group(e) => crate::svc::capture::write(
                                output.cast::<GROUP_RELATIONSHIP_ENTRY>(),
                                e,
                                mode,
                            ),
                        }
                    };
                    if let Err(status) = write {
                        return status;
                    }
                    if let Err(status) = report(entry.length()) {
                        return status;
                    }
                    STATUS_SUCCESS
                }
                Answer::NotImplemented if crate::svc::capture::is_user(mode) => {
                    STATUS_NOT_IMPLEMENTED
                }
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
            // SAFETY: per the contract; fault-protected for `UserMode`.
            let node = match unsafe { crate::svc::capture::read(input.cast::<u16>(), mode) } {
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
            if let Err(status) =
                // SAFETY: single NUMA node (0), local distance 10; fault-protected.
                unsafe { crate::svc::capture::write(output.cast::<u32>(), 10u32, mode) }
            {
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
            #[cfg(target_arch = "x86_64")]
            const NATIVE_ENTRY: u32 = 0x000F_8664;
            #[cfg(target_arch = "aarch64")]
            const NATIVE_ENTRY: u32 = 0x000F_AA64;
            let entries: [u32; 2] = [NATIVE_ENTRY, 0];
            // SAFETY: `output` has at least 8 writable bytes; fault-protected for `UserMode`.
            if let Err(status) = unsafe {
                crate::svc::capture::copy_to_caller(
                    output.cast::<u8>(),
                    core::slice::from_raw_parts(entries.as_ptr().cast::<u8>(), 8),
                    mode,
                )
            } {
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
                // SAFETY: per the contract; fault-protected for `UserMode`.
                match unsafe {
                    crate::svc::capture::read(
                        input.cast::<SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT>(),
                        mode,
                    )
                } {
                    Ok(v) => Some(v),
                    Err(status) => return status,
                }
            } else {
                None
            };
            match rules::interrupt_steering(question.as_ref(), input_length, output_length) {
                Answer::Status(status, length) => failed(status, length),
                Answer::Written(steered) => {
                    // SAFETY: per the contract; fault-protected for `UserMode`.
                    let wrote =
                        unsafe { crate::svc::capture::write(output.cast::<u32>(), steered, mode) };
                    if let Err(status) = wrote {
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
        _ if crate::svc::capture::is_user(mode) => STATUS_INVALID_INFO_CLASS,
        _ => crate::kd::bugcheck(format_args!(
            "NtQuerySystemInformationEx: NK does not implement information class {class}"
        )),
    }
}
