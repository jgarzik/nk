//! `NtQuerySystemInformationEx` core logic: processor topology relationships,
//! NUMA node distances, supported processor architectures, and interrupt
//! steering (`nk_executive::sysinfo_ex`).

#![allow(non_snake_case)]
#![deny(unsafe_code)]

use crate::kcore::smp;
use crate::syscall::capture::Requestor;
use alloc::vec::Vec;
use nk_executive::sysinfo_ex::{self as rules, Answer};
use nk_ntabi::status::{
    NTSTATUS, NtError, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS,
};
use nk_ntabi::sysinfo::{
    RELATION_GROUP, RELATION_NUMA_NODE, SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT,
};

/// Result produced by [`query_system_information_ex_core`].
pub(super) enum SysInfoExOutcome {
    /// Copy `bytes` to `output` and write `reported` to `return_length`.
    Bytes { bytes: Vec<u8>, reported: u32 },
    /// Write `[u32; 2]` to `output` and `8` to `return_length`.
    Architectures([u32; 2]),
    /// Write `u32` to `output` and `4` to `return_length`.
    Steering(u32),
    /// Return `status`, writing `length` to `return_length` when `Some`.
    Fail {
        status: NTSTATUS,
        length: Option<u32>,
    },
}

/// Core implementation of `SystemLogicalProcessorAndGroupInformation` (107).
pub(super) fn query_logical_processor_and_group(
    rq: &Requestor<'_>,
    relationship: u32,
    output_length: u32,
) -> SysInfoExOutcome {
    if relationship != RELATION_NUMA_NODE && relationship != RELATION_GROUP {
        if rq.is_user() {
            return SysInfoExOutcome::Fail {
                status: STATUS_NOT_IMPLEMENTED,
                length: None,
            };
        }
        crate::debug::bugcheck(format_args!(
            "NtQuerySystemInformationEx: NK does not implement processor relationship {relationship}"
        ));
    }
    let topo = smp::topology();
    let online = smp::online_set();
    let mut staged = Vec::new();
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
                staged.extend_from_slice(nk_pod::as_bytes_slice(core::slice::from_ref(&header)));
                staged.extend_from_slice(nk_pod::as_bytes_slice(infos));
            }
            nk_kcore::topology::MultiRecord::Processor(_) => {}
        },
    );
    if status != STATUS_SUCCESS {
        return SysInfoExOutcome::Fail {
            status,
            length: Some(needed),
        };
    }
    SysInfoExOutcome::Bytes {
        bytes: staged,
        reported: needed,
    }
}

/// Core implementation of `SystemNodeDistanceInformation` (121).
pub(super) fn query_node_distance(
    node: u16,
    output_length: u32,
) -> Result<SysInfoExOutcome, NtError> {
    let highest = smp::highest_node_number();
    if node > highest {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let count = usize::from(highest) + 1;
    let needed = u32::try_from(count * 4).unwrap_or(u32::MAX);
    if output_length < needed {
        return Ok(SysInfoExOutcome::Fail {
            status: STATUS_INFO_LENGTH_MISMATCH,
            length: Some(needed),
        });
    }
    let mut staged = crate::rt::try_vec_with_capacity(count * 4)?;
    for i in 0..=highest {
        let dist: u32 = if i == node { 10 } else { 20 };
        staged.extend_from_slice(&dist.to_le_bytes());
    }
    Ok(SysInfoExOutcome::Bytes {
        bytes: staged,
        reported: needed,
    })
}

/// Core implementation of `SystemSupportedProcessorArchitectures` (181).
pub(super) fn query_supported_architectures(output_length: u32) -> SysInfoExOutcome {
    const NEEDED: u32 = 8;
    if output_length < NEEDED {
        return SysInfoExOutcome::Fail {
            status: STATUS_BUFFER_TOO_SMALL,
            length: Some(NEEDED),
        };
    }
    let native_entry: u32 = 0x000F_0000 | u32::from(crate::arch::IMAGE_FILE_MACHINE);
    SysInfoExOutcome::Architectures([native_entry, 0])
}

/// Core implementation of `SystemInterruptSteeringInformation` (180).
pub(super) fn query_interrupt_steering(
    rq: &Requestor<'_>,
    question: Option<&SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT>,
    input_length: u32,
    output_length: u32,
) -> SysInfoExOutcome {
    match rules::interrupt_steering(question, input_length, output_length) {
        Answer::Status(status, length) => SysInfoExOutcome::Fail { status, length },
        Answer::Written(steered) => SysInfoExOutcome::Steering(steered),
        Answer::NotImplemented if rq.is_user() => SysInfoExOutcome::Fail {
            status: STATUS_NOT_IMPLEMENTED,
            length: None,
        },
        Answer::NotImplemented => crate::debug::bugcheck(format_args!(
            "NtQuerySystemInformationEx: NK does not implement the steering mode of one interrupt (GSIV {:#x})",
            question.map_or(0, |q| q.Gsiv)
        )),
    }
}
