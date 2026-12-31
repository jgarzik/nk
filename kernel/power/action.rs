//! `ZwInitiatePowerAction`: a driver asks for the system's power state
//! to change.

#![deny(unsafe_code)]

use crate::lib::power::action::{Outcome, outcome};
use nk_ntabi::status::{
    NtResult, NtSuccess, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED,
    STATUS_PRIVILEGE_NOT_HELD,
};

/// `ZwInitiatePowerAction` (exported; documented for user mode as
/// `NtInitiatePowerAction`): ask for `action`, a `POWER_ACTION`.
/// `acpi.sys` asks for a shutdown when the power button is pressed and
/// when a thermal zone passes its critical temperature.
///
/// Invalid parameter combinations are refused up front
/// (`crate::lib::power::action`; unmeasured kernel-only validation in
/// `doc/BUGS.md`). A shutdown that ends with the power off flushes dirty
/// cache pages (matching `NtShutdownSystem`) and powers
/// the machine off through the path the kernel itself ends a run by:
/// the devices and file systems registered for it are sent their
/// shutdown requests, and the power goes off. In selftest mode a
/// privileged user-mode request flushes dirty cache pages and returns
/// `STATUS_SUCCESS` without powering off the test machine.
///
/// Partial: any other action (sleep, hibernation, a restart, none)
/// goes to Windows' policy manager, which NK lacks, and stops the
/// system naming the action.
pub(crate) fn initiate_power_action(
    rq: &crate::syscall::capture::Requestor<'_>,
    action: i32,
    lightest_state: i32,
    flags: u32,
    _asynchronous: u8,
) -> NtResult {
    match outcome(action, lightest_state, flags) {
        Outcome::Invalid => Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
        Outcome::PowerOff => {
            if !crate::security::access::check_privilege(
                rq,
                crate::lib::security::token::SE_SHUTDOWN_PRIVILEGE,
            ) {
                return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
            }
            crate::cache::lazy::shutdown_flush();
            if !crate::os_boot_active() && rq.is_user() {
                return Ok(NtSuccess::SUCCESS);
            }
            let who = if rq.is_user() {
                "user mode"
            } else {
                "a driver"
            };
            kprintln!("po: {who} asked for a shutdown (flags {flags:#x}): powering off");
            crate::io::shutdown::shutdown_system();
            crate::hal::power_off_or_halt()
        }
        Outcome::NotImplemented if rq.is_user() => {
            if !crate::security::access::check_privilege(
                rq,
                crate::lib::security::token::SE_SHUTDOWN_PRIVILEGE,
            ) {
                return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
            }
            Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
        }
        Outcome::NotImplemented => crate::debug::bugcheck(format_args!(
            "ZwInitiatePowerAction: NK does not implement power action {action} (lightest \
             system state {lightest_state}, flags {flags:#x})"
        )),
    }
}

#[cfg(feature = "selftest")]
/// For the self-tests.
pub(crate) fn test() -> Result<(), &'static str> {
    // What `acpi.sys` passes, but for one value out of range each.
    for (action, state, flags) in [
        (8, 4, 0x4100_0004),
        (6, 8, 0x4100_0004),
        (6, 4, 0x5100_0004),
        (6, 4, 0x4100_0044),
        (2, 5, 0),
    ] {
        if crate::syscall::zw::ZwInitiatePowerAction(action, state, flags, 0)
            != STATUS_INVALID_PARAMETER
        {
            return Err("a power action Windows refuses outright was not refused");
        }
    }
    // User-mode callers without `SeShutdownPrivilege` enabled must get
    // `STATUS_PRIVILEGE_NOT_HELD` (never a bugcheck or power-off), and invalid
    // actions still return `STATUS_INVALID_PARAMETER`.
    crate::testhooks::with_user_previous_mode(|| {
        if crate::syscall::nt::NtInitiatePowerAction(8, 4, 0x4100_0004, 0)
            != STATUS_INVALID_PARAMETER
        {
            return Err(
                "user-mode NtInitiatePowerAction(invalid) did not return STATUS_INVALID_PARAMETER",
            );
        }
        if crate::syscall::nt::NtInitiatePowerAction(2, 2, 0, 0) != STATUS_PRIVILEGE_NOT_HELD {
            return Err(
                "unprivileged user-mode NtInitiatePowerAction(Sleep) did not return STATUS_PRIVILEGE_NOT_HELD",
            );
        }
        if crate::syscall::nt::NtInitiatePowerAction(6, 4, 0x4100_0004, 0)
            != STATUS_PRIVILEGE_NOT_HELD
        {
            return Err(
                "unprivileged user-mode NtInitiatePowerAction(PowerOff) did not return STATUS_PRIVILEGE_NOT_HELD",
            );
        }
        Ok(())
    })?;
    // With `SeShutdownPrivilege` enabled, a user-mode `PowerOff` request must
    // flush dirty cache pages before returning (in selftest mode) or shutting
    // down (in OS-boot mode), matching `NtShutdownSystem`.
    let proc = crate::process::cid::lookup_process(crate::process::process::current_pid() as u64)
        .map_err(|_| "po.power-action: current process not in CID table")?;
    let tok = proc
        .primary_token()
        .ok_or("po.power-action: current process has no primary token")?;
    let was_enabled = tok.privilege_enabled(crate::lib::security::token::SE_SHUTDOWN_PRIVILEGE);
    tok.adjust_privileges(
        false,
        &[(
            crate::lib::security::token::SE_SHUTDOWN_PRIVILEGE,
            crate::lib::security::token::SE_PRIVILEGE_ENABLED,
        )],
        None,
    );
    let before = crate::cache::lazy::shutdown_drain_gen();
    let res = crate::testhooks::with_user_previous_mode(|| {
        let st = crate::syscall::nt::NtInitiatePowerAction(6, 4, 0x4100_0004, 0);
        if st != nk_ntabi::status::STATUS_SUCCESS {
            return Err(
                "privileged user-mode NtInitiatePowerAction(PowerOff) did not return STATUS_SUCCESS",
            );
        }
        if crate::cache::lazy::shutdown_drain_gen() <= before {
            return Err("NtInitiatePowerAction(PowerOff) did not flush dirty cache pages");
        }
        Ok(())
    });
    if !was_enabled {
        tok.adjust_privileges(
            false,
            &[(crate::lib::security::token::SE_SHUTDOWN_PRIVILEGE, 0)],
            None,
        );
    }
    res?;
    Ok(())
}
