//! The rules of `NtQuerySystemInformationEx`: the classes that take an
//! input buffer: that there must be one, and whether interrupts are
//! steered.
//!
//! What Windows 10 19045.2006 answers a program is in the `sys.ex` line of
//! `oracle/user/nkt.txt`. It does not tell a program about interrupt
//! steering, so what a driver is told is not measured (`doc/BUGS.md`).

use nk_ntabi::status::{NTSTATUS, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_PARAMETER};
use nk_ntabi::sysinfo::SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT;

/// What a query comes to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer<T> {
    /// Return the status; the return length, where there is one to
    /// set.
    Status(NTSTATUS, Option<u32>),
    /// Write the answer, report its length, return `STATUS_SUCCESS`.
    Written(T),
    /// A part of the class NK does not have: stop, naming it.
    NotImplemented,
}

/// What every class needs before it is looked at: an input buffer of
/// some length.
pub fn has_input(input_is_null: bool, input_length: u32) -> Result<(), NTSTATUS> {
    if input_is_null || input_length == 0 {
        Err(STATUS_INVALID_PARAMETER)
    } else {
        Ok(())
    }
}

/// `SystemInterruptSteeringInformation`: whether the kernel steers
/// interrupts between processors, which NK does not. The answer is a
/// `u32` whose low bit says so.
///
/// | Query | Outcome |
/// | --- | --- |
/// | an input that is not the 0x18-byte one | `STATUS_INFO_LENGTH_MISMATCH` |
/// | an output of under 4 bytes | `STATUS_INFO_LENGTH_MISMATCH`, the length 4 |
/// | the controller's interrupts, no particular one | 0: not steered |
/// | one interrupt's steering mode | not implemented |
pub fn interrupt_steering(
    input: Option<&SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT>,
    input_length: u32,
    given: u32,
) -> Answer<u32> {
    let wanted = size_of::<SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT>() as u32;
    let Some(input) = input.filter(|_| input_length == wanted) else {
        return Answer::Status(STATUS_INFO_LENGTH_MISMATCH, None);
    };
    if given < 4 {
        return Answer::Status(STATUS_INFO_LENGTH_MISMATCH, Some(4));
    }
    if input.ControllerInterrupt != 0 && input.Gsiv == u32::MAX {
        Answer::Written(0)
    } else {
        Answer::NotImplemented
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nk_ntabi::interrupt::GROUP_AFFINITY;

    #[test]
    fn an_input_is_required() {
        assert_eq!(has_input(false, 4), Ok(()));
        assert_eq!(has_input(true, 4), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(has_input(false, 0), Err(STATUS_INVALID_PARAMETER));
    }

    fn steering(gsiv: u32, controller: u8) -> SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT {
        SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT {
            Gsiv: gsiv,
            ControllerInterrupt: controller,
            EdgeInterrupt: 0,
            IsPrimaryInterrupt: 0,
            TargetAffinity: GROUP_AFFINITY {
                Mask: 0,
                Group: 0,
                Reserved: [0; 3],
            },
        }
    }

    #[test]
    fn interrupts_are_not_steered() {
        // pci.sys's question.
        let all = steering(u32::MAX, 1);
        assert_eq!(interrupt_steering(Some(&all), 0x18, 4), Answer::Written(0));
        assert_eq!(
            interrupt_steering(Some(&all), 0x18, 3),
            Answer::Status(STATUS_INFO_LENGTH_MISMATCH, Some(4))
        );
        assert_eq!(
            interrupt_steering(Some(&all), 0x10, 4),
            Answer::Status(STATUS_INFO_LENGTH_MISMATCH, None)
        );
        assert_eq!(
            interrupt_steering(None, 0x18, 4),
            Answer::Status(STATUS_INFO_LENGTH_MISMATCH, None)
        );
        // One interrupt's mode.
        assert_eq!(
            interrupt_steering(Some(&steering(5, 1)), 0x18, 4),
            Answer::NotImplemented
        );
        assert_eq!(
            interrupt_steering(Some(&steering(u32::MAX, 0)), 0x18, 4),
            Answer::NotImplemented
        );
    }
}
