//! `NtQuerySystemInformationEx`: the questions about the system that
//! come with an input. Answered: the NUMA node and the processor group
//! of `SystemLogicalProcessorAndGroupInformation`, and whether
//! interrupts are steered (`nk_executive::sysinfo_ex`). Any other class, and
//! the parts of these two NK does not have, stop the system naming
//! what was asked.

#![allow(non_snake_case)]
#![deny(unsafe_code)]

use crate::kcore::smp;
use crate::syscall::capture::{Requestor, UserInBuf, UserOut, UserOutBuf};
use nk_executive::sysinfo_ex::{self as rules, Answer};
use nk_ntabi::status::{
    NTSTATUS, NtResult, NtSuccess, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS,
};
use nk_ntabi::sysinfo::{
    RELATION_GROUP, RELATION_NUMA_NODE, SYSTEM_INTERRUPT_STEERING_INFORMATION_CLASS,
    SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT,
    SYSTEM_LOGICAL_PROCESSOR_AND_GROUP_INFORMATION_CLASS,
};

fn fail_with_len(
    return_length: UserOut<'_, u32>,
    status: NTSTATUS,
    length: Option<u32>,
) -> NtResult {
    if let Some(length) = length {
        return_length.write_opt(length)?;
    }
    Err(status.into())
}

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
pub(crate) fn query_system_information_ex(
    rq: &Requestor<'_>,
    class: u32,
    input: UserInBuf<'_>,
    input_length: u32,
    mut output: UserOutBuf<'_>,
    output_length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    rules::has_input(input.is_null(), input_length)?;
    match class {
        SYSTEM_LOGICAL_PROCESSOR_AND_GROUP_INFORMATION_CLASS => {
            if input_length < 4 {
                return fail_with_len(return_length, STATUS_INVALID_PARAMETER, None);
            }
            let relationship = input.read::<u32>()?;
            if relationship != RELATION_NUMA_NODE && relationship != RELATION_GROUP {
                if rq.is_user() {
                    return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
                }
                crate::debug::bugcheck(format_args!(
                    "NtQuerySystemInformationEx: NK does not implement processor relationship {relationship}"
                ));
            }
            let topo = smp::topology();
            let online = smp::online_set();
            let mut staged = alloc::vec::Vec::new();
            let (status, needed) = nk_kcore::topology::relationships_multi(
                &topo,
                &online,
                None,
                relationship,
                output_length,
                |_at, record| match *record {
                    nk_kcore::topology::MultiRecord::NumaNode(e) => {
                        staged.extend_from_slice(nk_pod::as_bytes_slice(core::slice::from_ref(&e)));
                    }
                    nk_kcore::topology::MultiRecord::Group { header, infos } => {
                        staged.extend_from_slice(nk_pod::as_bytes_slice(core::slice::from_ref(
                            &header,
                        )));
                        staged.extend_from_slice(nk_pod::as_bytes_slice(infos));
                    }
                    nk_kcore::topology::MultiRecord::Processor(_) => {}
                },
            );
            if status != STATUS_SUCCESS {
                return fail_with_len(return_length, status, Some(needed));
            }
            output.copy_from_slice(&staged)?;
            return_length.write_opt(needed)?;
            Ok(NtSuccess::SUCCESS)
        }
        // `SystemNodeDistanceInformation` (121): input is a `USHORT` NUMA node
        // number; output is one `ULONG` SLIT distance per node (10 = local, 20 = remote).
        121 => {
            if input_length < 2 {
                return fail_with_len(return_length, STATUS_INFO_LENGTH_MISMATCH, Some(2));
            }
            let node = input.read::<u16>()?;
            let highest = crate::kcore::smp::highest_node_number();
            if node > highest {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let count = usize::from(highest) + 1;
            let needed = u32::try_from(count * 4).unwrap_or(u32::MAX);
            if output_length < needed {
                return fail_with_len(return_length, STATUS_INFO_LENGTH_MISMATCH, Some(needed));
            }
            let mut staged = crate::rt::try_vec_with_capacity(count * 4)?;
            for i in 0..=highest {
                let dist: u32 = if i == node { 10 } else { 20 };
                staged.extend_from_slice(&dist.to_le_bytes());
            }
            output.copy_from_slice(&staged)?;
            return_length.write_opt(needed)?;
            Ok(NtSuccess::SUCCESS)
        }
        // `SystemSupportedProcessorArchitectures` (181): returns a 0-terminated
        // array of `SYSTEM_SUPPORTED_PROCESSOR_ARCHITECTURES_INFORMATION` (`u32`).
        // NK supports only its native architecture (no WoW64 guest layer).
        181 => {
            if input_length < 8 {
                return fail_with_len(return_length, STATUS_INFO_LENGTH_MISMATCH, Some(8));
            }
            const NEEDED: u32 = 8;
            if output_length < NEEDED {
                return fail_with_len(return_length, STATUS_BUFFER_TOO_SMALL, Some(NEEDED));
            }
            // Bits: low 16 = IMAGE_FILE_MACHINE_*, bit 16 = KernelMode,
            // bit 17 = UserMode, bit 18 = Native, bit 19 = Process.
            let native_entry: u32 = 0x000F_0000 | u32::from(crate::arch::IMAGE_FILE_MACHINE);
            let entries: [u32; 2] = [native_entry, 0];
            output.write(entries)?;
            return_length.write_opt(NEEDED)?;
            Ok(NtSuccess::SUCCESS)
        }
        SYSTEM_INTERRUPT_STEERING_INFORMATION_CLASS => {
            let whole =
                input_length as usize >= size_of::<SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT>();
            let question = if whole {
                Some(input.read::<SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT>()?)
            } else {
                None
            };
            match rules::interrupt_steering(question.as_ref(), input_length, output_length) {
                Answer::Status(status, length) => fail_with_len(return_length, status, length),
                Answer::Written(steered) => {
                    output.write::<u32>(steered)?;
                    return_length.write_opt(4)?;
                    Ok(NtSuccess::SUCCESS)
                }
                Answer::NotImplemented if rq.is_user() => {
                    Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
                }
                Answer::NotImplemented => crate::debug::bugcheck(format_args!(
                    "NtQuerySystemInformationEx: NK does not implement the steering mode of one interrupt (GSIV {:#x})",
                    question.map_or(0, |q| q.Gsiv)
                )),
            }
        }
        _ if rq.is_user() => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
        _ => crate::debug::bugcheck(format_args!(
            "NtQuerySystemInformationEx: NK does not implement information class {class}"
        )),
    }
}
