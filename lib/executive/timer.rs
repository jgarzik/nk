//! Executive timers (`EX_TIMER`): what the arguments of `ExAllocateTimer`
//! and `ExSetTimer` mean.
//! <https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/exxxxtimer-routines-and-ex-timer-objects>
//!
//! An executive timer is a kernel timer the kernel allocates, with a
//! callback; setting, expiring and waiting are the kernel timer's. What
//! is decided here is which attribute bits make which timer, and what a
//! period in 100 ns units is to a kernel timer, which counts in
//! milliseconds.

/// `EX_TIMER_HIGH_RESOLUTION`, from `wdm.h`.
pub const HIGH_RESOLUTION: u32 = 4;
/// `EX_TIMER_NO_WAKE`.
pub const NO_WAKE: u32 = 8;
/// `EX_TIMER_NOTIFICATION`.
pub const NOTIFICATION: u32 = 1 << 31;

/// What kind of timer the attributes ask for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Kind {
    /// Stays signalled until set again; otherwise satisfying one wait
    /// resets it.
    pub notification: bool,
    /// Asked to expire closer to its time than the clock tick allows.
    pub high_resolution: bool,
}

/// Attributes `ExAllocateTimer` does not accept.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BadAttributes {
    /// High resolution and no-wake together: Windows stops the system.
    Conflict,
    /// A bit Windows does not define.
    Unknown,
}

/// The timer `ExAllocateTimer`'s attributes ask for.
pub const fn kind(attributes: u32) -> Result<Kind, BadAttributes> {
    if attributes & !(HIGH_RESOLUTION | NO_WAKE | NOTIFICATION) != 0 {
        return Err(BadAttributes::Unknown);
    }
    if attributes & HIGH_RESOLUTION != 0 && attributes & NO_WAKE != 0 {
        return Err(BadAttributes::Conflict);
    }
    Ok(Kind {
        notification: attributes & NOTIFICATION != 0,
        high_resolution: attributes & HIGH_RESOLUTION != 0,
    })
}

/// The most `ExSetTimer`'s period may be: `MAXLONG`, in 100 ns units.
pub const MAXIMUM_PERIOD: i64 = i32::MAX as i64;

/// A period `ExSetTimer` does not accept: negative, or over
/// [`MAXIMUM_PERIOD`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadPeriod;

/// `ExSetTimer`'s period, in 100 ns units, as the milliseconds a kernel
/// timer repeats in; zero for a timer that fires once. A period that is
/// not a whole number of milliseconds is rounded up, so that the timer
/// never comes round early.
pub const fn period_ms(period: i64) -> Result<i32, BadPeriod> {
    if period < 0 || period > MAXIMUM_PERIOD {
        return Err(BadPeriod);
    }
    Ok(((period + 9_999) / 10_000) as i32)
}

/// Whether a timer of this kind may be set for `due_time`: a
/// high-resolution timer takes only a time relative to now, which is a
/// negative one.
pub const fn due_time_allowed(kind: Kind, due_time: i64) -> bool {
    !kind.high_resolution || due_time < 0
}

/// A kind of interrupt-relative (IR) timer, which `NtCreateIRTimer`'s
/// caller names by a `ULONG` identifier: the kind's index in [`IR_TIMERS`]
/// in the low word, and which of its instances in the high word.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IrTimerKind {
    pub name: &'static str,
    /// The service SID a user-mode creator must hold (as a member of its
    /// token), if any; without one, user mode needs wake-timer access.
    pub service_sid: Option<&'static str>,
    /// How many instances the kind has.
    pub instances: u16,
}

/// The IR timer kinds of Windows 10 (`ExpIRTimerDescs`),
/// in identifier order. Index 0 is not an identifier a creator may use.
pub const IR_TIMERS: [IrTimerKind; 16] = [
    IrTimerKind {
        name: "Unknown",
        service_sid: None,
        instances: 1,
    },
    IrTimerKind {
        name: "TestIdentifier",
        service_sid: None,
        instances: 1,
    },
    IrTimerKind {
        name: "BrokerInfrastructure",
        service_sid: Some("S-1-5-80-1988685059-1921232356-378231328-2704142597-890457928"),
        instances: 1,
    },
    IrTimerKind {
        name: "TimeBrokerSvc",
        service_sid: Some("S-1-5-80-410965207-2550896871-1717734767-2321332215-3755966139"),
        instances: 1,
    },
    IrTimerKind {
        name: "LfSvc",
        service_sid: Some("S-1-5-80-3704025948-1094794811-1175534343-2088422159-783153058"),
        instances: 9,
    },
    IrTimerKind {
        name: "WinLogon",
        service_sid: None,
        instances: 1,
    },
    IrTimerKind {
        name: "Power",
        service_sid: Some("S-1-5-80-2343416411-2961288913-598565901-392633850-2111459193"),
        instances: 2,
    },
    IrTimerKind {
        name: "SensorService",
        service_sid: Some("S-1-5-80-869152694-422618349-3448047118-1397179936-2828741493"),
        instances: 1,
    },
    IrTimerKind {
        name: "NtosPo",
        service_sid: None,
        instances: 6,
    },
    IrTimerKind {
        name: "Acpi",
        service_sid: None,
        instances: 1,
    },
    IrTimerKind {
        name: "Button",
        service_sid: None,
        instances: 1,
    },
    IrTimerKind {
        name: "MsGpioClx",
        service_sid: None,
        instances: 2,
    },
    IrTimerKind {
        name: "ButtonConverter",
        service_sid: None,
        instances: 1,
    },
    IrTimerKind {
        name: "MsGpioWin32",
        service_sid: None,
        instances: 2,
    },
    IrTimerKind {
        name: "KNetPwrDepBroker",
        service_sid: None,
        instances: 2,
    },
    IrTimerKind {
        name: "Cmbatt",
        service_sid: None,
        instances: 1,
    },
];

/// The descriptor user mode is checked against (for access 1, with the
/// timer type's mapping) for an IR timer kind with no service SID: SYSTEM
/// and two service SIDs may set wake timers (`ExpCheckWakeTimerAccess`).
pub const WAKE_TIMER_SDDL: &str = "D:(A;;0x1;;;SY)\
    (A;;0x1;;;S-1-5-80-3557709225-3446934100-2592608561-3401846376-4273827271)\
    (A;;0x1;;;S-1-5-80-3704025948-1094794811-1175534343-2088422159-783153058)";

/// An IR timer identifier that names no kind, or an instance past the
/// kind's count (`STATUS_INVALID_PARAMETER`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadIrTimerId;

/// The identifier `id`, read: its kind, and whether its instance is one
/// the kind has. As Windows' `ExpCheckIRTimerAccess`, an instance equal
/// to the count passes this first check; such a timer may still be made
/// only by a holder of the kind's service SID.
pub fn ir_timer(id: u32) -> Result<(&'static IrTimerKind, bool), BadIrTimerId> {
    let (index, instance) = ((id & 0xFFFF) as usize, (id >> 16) as u16);
    if !(1..IR_TIMERS.len()).contains(&index) {
        return Err(BadIrTimerId);
    }
    let kind = &IR_TIMERS[index];
    if instance > kind.instances {
        return Err(BadIrTimerId);
    }
    Ok((kind, instance < kind.instances))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ir_timer_id_is_a_kind_and_an_instance() {
        let (kind, ok) = ir_timer(5).unwrap();
        assert_eq!((kind.name, kind.service_sid, ok), ("WinLogon", None, true));
        let (kind, ok) = ir_timer(4 | (8 << 16)).unwrap();
        assert_eq!((kind.name, ok), ("LfSvc", true));
        assert!(kind.service_sid.is_some());
        // The last kind, and its one instance.
        assert_eq!(
            ir_timer(15).map(|(k, ok)| (k.name, ok)),
            Ok(("Cmbatt", true))
        );
    }

    #[test]
    fn an_ir_timer_id_outside_the_table_is_refused() {
        for id in [0, 16, 0xFFFF, 0x1_0000] {
            assert_eq!(ir_timer(id), Err(BadIrTimerId), "{id:#x}");
        }
        // One past the count is refused; the count itself passes the first
        // check but is not an instance the kind has.
        assert_eq!(ir_timer(5 | (2 << 16)), Err(BadIrTimerId));
        assert_eq!(ir_timer(5 | (1 << 16)).map(|(_, ok)| ok), Ok(false));
        assert_eq!(ir_timer(8 | (6 << 16)).map(|(_, ok)| ok), Ok(false));
        assert_eq!(ir_timer(8 | (5 << 16)).map(|(_, ok)| ok), Ok(true));
    }

    #[test]
    fn the_attribute_bits_are_the_headers() {
        assert_eq!(
            (HIGH_RESOLUTION, NO_WAKE, NOTIFICATION),
            (4, 8, 0x8000_0000)
        );
    }

    #[test]
    fn attributes_choose_the_kind_of_timer() {
        let plain = Kind {
            notification: false,
            high_resolution: false,
        };
        assert_eq!(kind(0), Ok(plain));
        assert_eq!(kind(NO_WAKE), Ok(plain));
        assert_eq!(
            kind(NOTIFICATION),
            Ok(Kind {
                notification: true,
                ..plain
            })
        );
        assert_eq!(
            kind(HIGH_RESOLUTION),
            Ok(Kind {
                high_resolution: true,
                ..plain
            })
        );
        // The notification bit goes with either of the others.
        for other in [HIGH_RESOLUTION, NO_WAKE] {
            assert!(kind(NOTIFICATION | other).unwrap().notification);
        }
    }

    #[test]
    fn bad_attributes_are_refused() {
        assert_eq!(
            kind(HIGH_RESOLUTION | NO_WAKE),
            Err(BadAttributes::Conflict)
        );
        assert_eq!(
            kind(HIGH_RESOLUTION | NO_WAKE | NOTIFICATION),
            Err(BadAttributes::Conflict)
        );
        for bit in [1, 2, 16, 1 << 30] {
            assert_eq!(kind(bit), Err(BadAttributes::Unknown), "{bit:#x}");
            assert_eq!(kind(bit | NOTIFICATION), Err(BadAttributes::Unknown));
        }
        // An unknown bit is noticed before a conflict.
        assert_eq!(
            kind(1 | HIGH_RESOLUTION | NO_WAKE),
            Err(BadAttributes::Unknown)
        );
    }

    #[test]
    fn a_period_becomes_whole_milliseconds_never_fewer() {
        assert_eq!(period_ms(0), Ok(0));
        assert_eq!(period_ms(1), Ok(1));
        assert_eq!(period_ms(9_999), Ok(1));
        assert_eq!(period_ms(10_000), Ok(1));
        assert_eq!(period_ms(10_001), Ok(2));
        assert_eq!(period_ms(100_000), Ok(10));
        assert_eq!(period_ms(156_250), Ok(16));
        assert_eq!(period_ms(MAXIMUM_PERIOD), Ok(214_749));
        for period in [0, 1, 5_000, 10_000, 123_456, MAXIMUM_PERIOD] {
            let ms = i64::from(period_ms(period).unwrap());
            assert!(ms * 10_000 >= period && (ms - 1) * 10_000 < period.max(1));
        }
    }

    #[test]
    fn a_period_out_of_range_is_refused() {
        for period in [-1, i64::MIN, MAXIMUM_PERIOD + 1, i64::MAX] {
            assert_eq!(period_ms(period), Err(BadPeriod), "{period}");
        }
    }

    #[test]
    fn a_high_resolution_timer_takes_only_relative_times() {
        let high = kind(HIGH_RESOLUTION).unwrap();
        let plain = kind(0).unwrap();
        assert!(due_time_allowed(high, -1));
        assert!(due_time_allowed(high, i64::MIN));
        assert!(!due_time_allowed(high, 0));
        assert!(!due_time_allowed(high, 132_000_000_000_000_000));
        for due_time in [-1, 0, 1, i64::MAX] {
            assert!(due_time_allowed(plain, due_time));
        }
    }
}
