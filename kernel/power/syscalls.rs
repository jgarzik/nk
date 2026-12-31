//! Power manager system call adapters
//! (`NtInitiatePowerAction`, `NtPowerInformation`, `NtSetThreadExecutionState`).

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::{
    FIRMWARE_TABLE_INFORMATION_REGISTERED, INTERNAL, INTERNAL_DRIPS_CLEAR_DEVICE_FLAGS,
    INTERNAL_DRIPS_INPUT, INTERNAL_DRIPS_SET_DEVICE_FLAGS, INTERNAL_SLEEP_STUDY_ROUTINES,
    PDC_INVOCATION, PLATFORM_INFORMATION, POWER_SETTING_NOTIFICATION_NAME,
    QUERY_POTENTIAL_DRIPS_CONSTRAINT, SYSTEM_BATTERY_STATE, SYSTEM_EXECUTION_STATE,
    SYSTEM_POWER_CAPABILITIES, SYSTEM_POWER_INFORMATION, SYSTEM_POWER_LOGGING_ENTRY, action,
};
use crate::lib::power::logging::Logged;
use crate::syscall::capture::{Requestor, UserInBuf, UserOut, UserOutBuf};
use nk_ntabi::status::{
    NTSTATUS, NtResult, NtSuccess, STATUS_ACCESS_DENIED, STATUS_ACCESS_VIOLATION,
    STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_NOT_IMPLEMENTED, STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_COLLISION,
    STATUS_PRIVILEGE_NOT_HELD, STATUS_SUCCESS,
};

/// [`ZwInitiatePowerAction`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwinitiatepoweraction).
pub(crate) fn initiate_power_action(
    rq: &Requestor<'_>,
    action_code: i32,
    lightest_state: i32,
    flags: u32,
    asynchronous: u8,
) -> NtResult {
    action::initiate_power_action(rq, action_code, lightest_state, flags, asynchronous)
}

/// [`ZwPowerInformation`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwpowerinformation):
/// read or set power information of one level.
pub(crate) fn power_information(
    rq: &Requestor<'_>,
    level: i32,
    input: UserInBuf<'_>,
    input_length: u32,
    mut output: UserOutBuf<'_>,
    output_length: u32,
) -> NtResult {
    let is_user = rq.is_user();
    let input_length = if input.is_null() { 0 } else { input_length };
    let output_length = if output.is_null() { 0 } else { output_length };
    if is_user {
        if input_length > 0 {
            input.probe_read(input_length as usize, 1)?;
        }
        if output_length > 0 {
            output.probe_read(output_length as usize, 1)?;
        }
    }
    let zero_output = |dst: &mut UserOutBuf<'_>, len: u32| -> NtResult {
        const MAX_ZERO_LEN: u32 = 64 * 1024;
        if dst.is_null() || len == 0 {
            return Ok(NtSuccess::SUCCESS);
        }
        if is_user && len > MAX_ZERO_LEN {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        const CHUNK: usize = 4096;
        let zeros = [0u8; CHUNK];
        let mut off = 0usize;
        let total = len as usize;
        while off < total {
            let n = total.saturating_sub(off).min(CHUNK);
            if dst.addr().checked_add(off).is_none() {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
            }
            let Some(slice) = zeros.get(..n) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            };
            dst.write_slice_at(off, slice)?;
            off = off.saturating_add(n);
        }
        Ok(NtSuccess::SUCCESS)
    };
    match level {
        SYSTEM_POWER_CAPABILITIES => {
            const CAPS_SIZE: u32 = 76;
            if output_length < CAPS_SIZE {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            let mut caps = [0u8; CAPS_SIZE as usize];
            if let Some(b) = caps.get_mut(7) {
                *b = 1; // SystemS5 = TRUE
            }
            if let Some(slot) = caps.get_mut(68..72) {
                slot.copy_from_slice(&1u32.to_le_bytes()); // MinDeviceWakeState = PowerSystemWorking
            }
            output.copy_from_slice(&caps)?;
            Ok(NtSuccess::SUCCESS)
        }
        SYSTEM_BATTERY_STATE => {
            const BATT_SIZE: u32 = 32;
            if output_length < BATT_SIZE {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            let mut batt = [0u8; BATT_SIZE as usize];
            if let Some(b) = batt.get_mut(0) {
                *b = 1; // AcOnLine = TRUE, BatteryPresent = FALSE
            }
            output.copy_from_slice(&batt)?;
            Ok(NtSuccess::SUCCESS)
        }
        // Read-only: both refuse input, and a caller that may not set power
        // state for lack of the privilege first.
        SYSTEM_POWER_INFORMATION | SYSTEM_EXECUTION_STATE => {
            if input_length != 0
                && !crate::security::access::check_privilege(
                    rq,
                    crate::lib::security::token::SE_SHUTDOWN_PRIVILEGE,
                )
            {
                return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
            }
            if input_length != 0 || output_length == 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if level == SYSTEM_EXECUTION_STATE {
                if output_length < 4 {
                    return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
                }
                output.write(super::execution_state())?;
            } else {
                if output_length < 16 {
                    return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
                }
                // No idle timeout is set, so no idleness is measured and
                // sleep is never due; active cooling.
                let information: [u32; 4] = [0, 0, u32::MAX, 0];
                output.write(information)?;
            }
            Ok(NtSuccess::SUCCESS)
        }
        SYSTEM_POWER_LOGGING_ENTRY => {
            if is_user
                && !crate::security::access::has_privilege_id(
                    crate::lib::security::token::SE_TCB_PRIVILEGE,
                    rq,
                )
            {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            if input_length == 0 || output_length != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if input_length < 8 {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            let mut raw = [0u8; 8];
            input.copy_to_slice(&mut raw)?;
            let reason = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let states = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            match super::log_sleep_disabled(reason, states) {
                Logged::Recorded => Ok(NtSuccess::SUCCESS),
                Logged::Already => Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_COLLISION)),
                Logged::NoMemory => Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)),
            }
        }
        PLATFORM_INFORMATION => {
            if output_length < 1 {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            output.write(0u8)?;
            Ok(NtSuccess::SUCCESS)
        }
        POWER_SETTING_NOTIFICATION_NAME => {
            if input_length < 16 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if output_length < 8 {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            let mut guid = [0u8; 16];
            input.copy_to_slice(&mut guid)?;
            let name = crate::executive::wnf::get_or_create_power_setting_state(guid, is_user)?;
            output.write(name)?;
            Ok(NtSuccess::SUCCESS)
        }
        59 => {
            if input.is_null() || input_length < 16 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            zero_output(&mut output, output_length)
        }
        FIRMWARE_TABLE_INFORMATION_REGISTERED => {
            if input_length != 0 || output_length != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            Ok(NtSuccess::SUCCESS)
        }
        PDC_INVOCATION if !is_user && input_length >= 16 => {
            extern "C" fn pdc_noop() -> NTSTATUS {
                STATUS_SUCCESS
            }
            if output_length == 160 {
                if output.is_null() {
                    return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
                }
                let p = pdc_noop as *const () as usize;
                for i in 0..20usize {
                    let off = i.saturating_mul(core::mem::size_of::<usize>());
                    output.write_at(off, p)?;
                }
                Ok(NtSuccess::SUCCESS)
            } else if output_length == 0 {
                Ok(NtSuccess::SUCCESS)
            } else {
                Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
            }
        }
        PDC_INVOCATION | QUERY_POTENTIAL_DRIPS_CONSTRAINT => {
            Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
        }
        41 => {
            if is_user {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            if output.is_null() || output_length < 0x10 {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            zero_output(&mut output, output_length)?;
            let flag_ptr = super::session_power_false_flag_addr();
            output.write_at(0, flag_ptr)?;
            output.write_at(core::mem::size_of::<usize>(), flag_ptr)?;
            Ok(NtSuccess::SUCCESS)
        }
        15 | 28 | 29 | 36 | 42 | 47 | 53 | 61 | 62 | 63 | 64 | 65 | 68 | 71 | 75 | 76 | 79 | 81 => {
            zero_output(&mut output, output_length)
        }
        8 | 30 | 31 | 94 | 95 => Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED)),
        INTERNAL => {
            if input_length < 8 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let cap = (input_length as usize).min(INTERNAL_DRIPS_INPUT as usize);
            let raw = input.capture_bytes(cap)?;
            let Some(req_b) = raw.get(0..4) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            };
            let request = u32::from_le_bytes(
                req_b
                    .try_into()
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?,
            );
            match request {
                INTERNAL_DRIPS_SET_DEVICE_FLAGS | INTERNAL_DRIPS_CLEAR_DEVICE_FLAGS => {
                    if is_user {
                        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
                    }
                    let st = super::drips_device_flags_for_kernel(
                        rq,
                        &raw,
                        request == INTERNAL_DRIPS_SET_DEVICE_FLAGS,
                    );
                    NtSuccess::from_status(st)
                }
                0x00 => {
                    if is_user {
                        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
                    }
                    zero_output(&mut output, output_length)
                }
                0x02 | 0x04 | 0x10..=0x1E => zero_output(&mut output, output_length),
                INTERNAL_SLEEP_STUDY_ROUTINES | 0x1F | 0x20 | 0x22 | 0x23 | 0x26 => {
                    Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
                }
                request if is_user => {
                    if crate::debug::trace_miss() {
                        crate::debug::print(format_args!(
                            "po: NtPowerInformation(INTERNAL, req={request:#x}) unimplemented for user\n"
                        ));
                    }
                    Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
                }
                request => crate::debug::bugcheck(format_args!(
                    "ZwPowerInformation: NK does not implement internal request {request:#x}"
                )),
            }
        }
        _ if is_user => {
            if crate::debug::trace_miss() {
                crate::debug::print(format_args!(
                    "po: NtPowerInformation(level={level}) unimplemented for user\n"
                ));
            }
            Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
        }
        _ => crate::debug::bugcheck(format_args!(
            "ZwPowerInformation: NK does not implement information level {level}"
        )),
    }
}

/// `NtSetThreadExecutionState`: record per-thread display/system stay-awake state
/// (`ARCH-C4`).
pub(crate) fn set_thread_execution_state(
    _rq: &Requestor<'_>,
    new_flags: u32,
    previous_flags: UserOut<'_, u32>,
) -> NtResult {
    let prev = super::set_execution_state(new_flags);
    previous_flags.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}
