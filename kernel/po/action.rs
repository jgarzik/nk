//! `ZwInitiatePowerAction`: a driver asks for the system's power state
//! to change.

#![deny(unsafe_code)]

use nk_ntabi::status::{
    NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_PRIVILEGE_NOT_HELD,
    STATUS_SUCCESS,
};
use nk_po::action::{Outcome, outcome};

/// `ZwInitiatePowerAction` (exported; documented for user mode as
/// `NtInitiatePowerAction`): ask for `action`, a `POWER_ACTION`.
/// `acpi.sys` asks for a shutdown when the power button is pressed and
/// when a thermal zone passes its critical temperature.
///
/// A request the pinned kernel refuses outright is refused the same
/// way (`nk_po::action`). A shutdown that ends with the power off
/// powers the machine off now, through the path the kernel itself ends
/// a run by: the devices registered for it are sent their shutdown
/// requests, and the power goes off. NK has no user mode to ask and no
/// file system to flush. It does not return.
///
/// Partial: any other action (sleep, hibernation, a restart, none)
/// goes to Windows' policy manager, which NK lacks, and stops the
/// system naming the action.
pub(crate) fn initiate_power_action(
    rq: &crate::svc::capture::Requestor<'_>,
    action: i32,
    lightest_state: i32,
    flags: u32,
    _asynchronous: u8,
) -> Result<NTSTATUS, NTSTATUS> {
    match outcome(action, lightest_state, flags) {
        Outcome::Invalid => Err(STATUS_INVALID_PARAMETER),
        Outcome::PowerOff => {
            if !crate::se::access::check_privilege(rq, nk_se::token::SE_SHUTDOWN_PRIVILEGE) {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            if !crate::os_boot_active() && rq.is_user() {
                return Ok(STATUS_SUCCESS);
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
            if !crate::se::access::check_privilege(rq, nk_se::token::SE_SHUTDOWN_PRIVILEGE) {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            Err(STATUS_NOT_IMPLEMENTED)
        }
        Outcome::NotImplemented => crate::kd::bugcheck(format_args!(
            "ZwInitiatePowerAction: NK does not implement power action {action} (lightest \
             system state {lightest_state}, flags {flags:#x})"
        )),
    }
}

#[cfg(feature = "selftest")]
/// For the self-tests.
pub fn test() -> Result<(), &'static str> {
    // What `acpi.sys` passes, but for one value out of range each.
    for (action, state, flags) in [
        (8, 4, 0x4100_0004),
        (6, 8, 0x4100_0004),
        (6, 4, 0x5100_0004),
        (6, 4, 0x4100_0044),
        (2, 5, 0),
    ] {
        if ZwInitiatePowerAction(action, state, flags, 0) != STATUS_INVALID_PARAMETER {
            return Err("a power action Windows refuses outright was not refused");
        }
    }
    // User-mode callers without `SeShutdownPrivilege` enabled must get
    // `STATUS_PRIVILEGE_NOT_HELD` (never a bugcheck or power-off), and invalid
    // actions still return `STATUS_INVALID_PARAMETER`.
    {
        let _um = crate::testhooks::PreviousModeGuard::enter(nk_ntabi::io::USER_MODE);
        if crate::svc::nt::NtInitiatePowerAction(8, 4, 0x4100_0004, 0) != STATUS_INVALID_PARAMETER {
            return Err(
                "user-mode NtInitiatePowerAction(invalid) did not return STATUS_INVALID_PARAMETER",
            );
        }
        if crate::svc::nt::NtInitiatePowerAction(2, 2, 0, 0) != STATUS_PRIVILEGE_NOT_HELD {
            return Err(
                "unprivileged user-mode NtInitiatePowerAction(Sleep) did not return STATUS_PRIVILEGE_NOT_HELD",
            );
        }
        if crate::svc::nt::NtInitiatePowerAction(6, 4, 0x4100_0004, 0) != STATUS_PRIVILEGE_NOT_HELD
        {
            return Err(
                "unprivileged user-mode NtInitiatePowerAction(PowerOff) did not return STATUS_PRIVILEGE_NOT_HELD",
            );
        }
    }
    Ok(())
}

pub use crate::svc::zw::ZwInitiatePowerAction;
