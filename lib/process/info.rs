//! Thread information: which classes
//! [`ZwSetInformationThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwsetinformationthread)
//! knows, and the arithmetic of priorities set through it.
//!
//! The facts are those of Windows 10 (19041 line), read from what the
//! routine does, class by class; Microsoft documents only some of the
//! classes
//! ([`THREADINFOCLASS`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryinformationthread)).

/// `ThreadPriority`: the thread's priority, a `KPRIORITY` (32 bits).
pub const THREAD_PRIORITY: u32 = 2;
/// `ThreadBasePriority`: the thread's base priority as a difference
/// from its process's, a `LONG`.
pub const THREAD_BASE_PRIORITY: u32 = 3;
/// `ThreadImpersonationToken`: a handle to the token the thread is to
/// impersonate, or null to stop.
pub const THREAD_IMPERSONATION_TOKEN: u32 = 5;

/// The highest class the routine looks at.
const LAST_CLASS: u32 = 0x32;

/// Classes below [`LAST_CLASS`] that can be queried but not set, or
/// that no longer mean anything.
const NEVER_SET: [u32; 18] = [
    0x0, 0x1, 0x6, 0x8, 0xB, 0xC, 0x10, 0x14, 0x15, 0x17, 0x1A, 0x1B, 0x1C, 0x23, 0x25, 0x28, 0x29,
    0x2D,
];

/// Whether Windows sets anything for information class `class`. A
/// class that it does not is `STATUS_INVALID_INFO_CLASS` before the
/// handle or the buffer is looked at.
pub const fn can_be_set(class: u32) -> bool {
    if class > LAST_CLASS {
        return false;
    }
    let mut i = 0;
    while i < NEVER_SET.len() {
        if NEVER_SET[i] == class {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `priority` is one `ThreadPriority` sets: 1 to 31. Checked
/// before the handle is looked at; one that is not is
/// `STATUS_INVALID_PARAMETER`.
pub const fn priority_allowed(priority: i32) -> bool {
    priority >= 1 && priority <= 31
}

/// Whether `increment` is a step `ThreadBasePriority` takes for a
/// thread of a process that is not in the real-time class: -2 to 2
/// (`THREAD_PRIORITY_LOWEST` to `THREAD_PRIORITY_HIGHEST`), and 16 and
/// -16, which stand for time-critical and idle. Checked after the
/// handle; a step that is not allowed is `STATUS_INVALID_PARAMETER`.
pub const fn base_increment_allowed(increment: i32) -> bool {
    matches!(increment, -16 | -2..=2 | 16)
}

/// A thread's priorities after its base priority is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseChange {
    /// The new base priority.
    pub base: u8,
    /// The new priority.
    pub priority: u8,
    /// The new saturation: 1 after a time-critical step, -1 after an
    /// idle one, else 0.
    pub saturation: i8,
    /// The step the thread was at before: what the change returns.
    pub was: i32,
}

/// What `KeSetBasePriorityThread` makes of a thread at `priority` with
/// base priority `base` and saturation `saturation`, in a process whose
/// base priority is `process_base`, when its base is set to
/// `increment` away from the process's.
///
/// The new base is the process's plus the step, kept within 1 to 15.
/// A saturating step (16 or more either way) puts the thread at its new
/// base. Any other step moves the thread's priority by as much as its
/// base moved, counting from its base if it had sunk below, and keeps
/// it within 1 to 15: a priority set apart from the base
/// (`KeSetPriorityThread`) keeps its distance.
///
/// For a process whose base priority is below 16, which is every
/// process outside the real-time class.
pub const fn set_base_priority(
    process_base: u8,
    base: u8,
    priority: u8,
    saturation: i8,
    increment: i32,
) -> BaseChange {
    debug_assert!(process_base < 16);
    let was = if saturation != 0 {
        saturation as i32 * 16
    } else {
        base as i32 - process_base as i32
    };
    let new_saturation = if increment >= 16 {
        1
    } else if increment <= -16 {
        -1
    } else {
        0
    };
    let new_base = clamp(process_base as i32 + increment);
    let new_priority = if new_saturation != 0 {
        new_base
    } else {
        let from = if priority >= 16 || priority > base {
            priority
        } else {
            base
        };
        clamp(from as i32 + new_base as i32 - base as i32)
    };
    BaseChange {
        base: new_base,
        priority: new_priority,
        saturation: new_saturation,
        was,
    }
}

/// `value` kept within the priorities of a thread that is not
/// real-time.
const fn clamp(value: i32) -> u8 {
    if value >= 16 {
        15
    } else if value <= 0 {
        1
    } else {
        value as u8
    }
}

/// Typed `PROCESSINFOCLASS` values handled by `NtQueryInformationProcess`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessQuery {
    Basic,
    QuotaLimits,
    VmCounters,
    Times,
    DebugPort,
    DefaultHardErrorMode,
    PriorityClass,
    HandleCount,
    DeviceMap,
    SessionInformation,
    Wow64Information,
    ImageFileName,
    LuidDeviceMapsEnabled,
    BreakOnTermination,
    DebugObjectHandle,
    DebugFlags,
    ExecuteFlags,
    Cookie,
    ImageInformation,
    ImageFileNameWin32,
    GroupInformation,
    ConsoleHostProcess,
    MitigationPolicy,
    ProtectionInformation,
    RaiseOnInvalidHandleClose,
    SubsystemInformation,
    SequenceNumber,
}

impl ProcessQuery {
    /// Classify a raw `PROCESSINFOCLASS` for `NtQueryInformationProcess`.
    pub const fn from_raw(class: u32) -> Option<Self> {
        match class {
            0 => Some(Self::Basic),
            1 => Some(Self::QuotaLimits),
            3 => Some(Self::VmCounters),
            4 => Some(Self::Times),
            7 => Some(Self::DebugPort),
            12 => Some(Self::DefaultHardErrorMode),
            18 => Some(Self::PriorityClass),
            20 => Some(Self::HandleCount),
            23 => Some(Self::DeviceMap),
            24 => Some(Self::SessionInformation),
            26 => Some(Self::Wow64Information),
            27 => Some(Self::ImageFileName),
            28 => Some(Self::LuidDeviceMapsEnabled),
            29 => Some(Self::BreakOnTermination),
            30 => Some(Self::DebugObjectHandle),
            31 => Some(Self::DebugFlags),
            34 => Some(Self::ExecuteFlags),
            36 => Some(Self::Cookie),
            37 => Some(Self::ImageInformation),
            43 => Some(Self::ImageFileNameWin32),
            45 => Some(Self::GroupInformation),
            49 => Some(Self::ConsoleHostProcess),
            52 => Some(Self::MitigationPolicy),
            61 => Some(Self::ProtectionInformation),
            71 => Some(Self::RaiseOnInvalidHandleClose),
            75 => Some(Self::SubsystemInformation),
            92 => Some(Self::SequenceNumber),
            _ => None,
        }
    }
}

/// Typed `PROCESSINFOCLASS` values handled by `NtSetInformationProcess`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSet {
    BasePriority,
    ExceptionPort,
    DefaultHardErrorMode,
    PriorityClass,
    DeviceMap,
    SessionInformation,
    PriorityBoost,
    BreakOnTermination,
    ExecuteFlags,
    TlsInformation,
    ConsoleHostProcess,
    MitigationPolicy,
    FaultInformation,
    TelemetryCoverage,
    RaiseOnInvalidHandleClose,
}

impl ProcessSet {
    /// Classify a raw `PROCESSINFOCLASS` for `NtSetInformationProcess`.
    pub const fn from_raw(class: u32) -> Option<Self> {
        match class {
            5 => Some(Self::BasePriority),
            8 => Some(Self::ExceptionPort),
            12 => Some(Self::DefaultHardErrorMode),
            18 => Some(Self::PriorityClass),
            23 => Some(Self::DeviceMap),
            24 => Some(Self::SessionInformation),
            25 => Some(Self::PriorityBoost),
            29 => Some(Self::BreakOnTermination),
            34 => Some(Self::ExecuteFlags),
            35 => Some(Self::TlsInformation),
            49 => Some(Self::ConsoleHostProcess),
            52 => Some(Self::MitigationPolicy),
            54 => Some(Self::FaultInformation),
            68 => Some(Self::TelemetryCoverage),
            71 => Some(Self::RaiseOnInvalidHandleClose),
            _ => None,
        }
    }
}

/// Typed `THREADINFOCLASS` values handled by `NtQueryInformationThread`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadQuery {
    Basic,
    Times,
    QuerySetWin32StartAddress,
    AmILastThread,
    IsIoPending,
    HideFromDebugger,
    IdealProcessor,
    IsTerminated,
    IoPriority,
    PagePriority,
    ActualBasePriority,
    GroupInformation,
    IdealProcessorEx,
    NameInformation,
}

impl ThreadQuery {
    /// Classify a raw `THREADINFOCLASS` for `NtQueryInformationThread`.
    pub const fn from_raw(class: u32) -> Option<Self> {
        match class {
            0 => Some(Self::Basic),
            1 => Some(Self::Times),
            9 => Some(Self::QuerySetWin32StartAddress),
            12 => Some(Self::AmILastThread),
            16 => Some(Self::IsIoPending),
            17 => Some(Self::HideFromDebugger),
            18 => Some(Self::IdealProcessor),
            20 => Some(Self::IsTerminated),
            22 => Some(Self::IoPriority),
            24 => Some(Self::PagePriority),
            25 => Some(Self::ActualBasePriority),
            30 => Some(Self::GroupInformation),
            33 => Some(Self::IdealProcessorEx),
            38 => Some(Self::NameInformation),
            _ => None,
        }
    }
}

/// Typed `THREADINFOCLASS` values handled by `NtSetInformationThread`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadSet {
    Priority,
    BasePriority,
    ImpersonationToken,
    ZeroTlsCell,
    HideFromDebugger,
    IdealProcessor,
    IoPriority,
    PagePriority,
    ActualBasePriority,
    GroupInformation,
    IdealProcessorEx,
    NameInformation,
}

impl ThreadSet {
    /// Classify a raw `THREADINFOCLASS` for `NtSetInformationThread`.
    pub const fn from_raw(class: u32) -> Option<Self> {
        match class {
            THREAD_PRIORITY => Some(Self::Priority),
            THREAD_BASE_PRIORITY => Some(Self::BasePriority),
            THREAD_IMPERSONATION_TOKEN => Some(Self::ImpersonationToken),
            10 => Some(Self::ZeroTlsCell),
            17 => Some(Self::HideFromDebugger),
            18 => Some(Self::IdealProcessor),
            22 => Some(Self::IoPriority),
            24 => Some(Self::PagePriority),
            25 => Some(Self::ActualBasePriority),
            30 => Some(Self::GroupInformation),
            33 => Some(Self::IdealProcessorEx),
            38 => Some(Self::NameInformation),
            _ => None,
        }
    }
}

/// Validate a 2-byte `PROCESS_PRIORITY_CLASS` (`[Foreground, PriorityClass]`).
///
/// Returns `Some((packed_u16, requires_inc_base_priority_priv))`, where class 4
/// (`REALTIME`) requires `SeIncreaseBasePriorityPrivilege` for user mode.
pub const fn validate_priority_class(bytes: [u8; 2]) -> Option<(u16, bool)> {
    if bytes[1] == 0 || bytes[1] > 6 {
        return None;
    }
    Some((u16::from_le_bytes(bytes), bytes[1] == 4))
}

/// Check whether a mitigation policy transition from `old` to `new` is allowed
/// (`UserMode` cannot clear bits already latched on).
pub const fn mitigation_update_allowed(old: u64, new: u64, is_user: bool) -> bool {
    !is_user || (old & !new) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_that_set_something() {
        for class in [THREAD_PRIORITY, THREAD_BASE_PRIORITY, 4, 7, 9, 0x32] {
            assert!(can_be_set(class), "class {class:#x}");
        }
        // The impersonation token is set by this routine too.
        assert!(can_be_set(THREAD_IMPERSONATION_TOKEN));
        for class in [0, 1, 6, 0x2D, 0x33, 0x7FFF, u32::MAX] {
            assert!(!can_be_set(class), "class {class:#x}");
        }
        assert_eq!(
            (0..=LAST_CLASS).filter(|&class| !can_be_set(class)).count(),
            NEVER_SET.len()
        );
    }

    #[test]
    fn priorities_and_steps_that_are_accepted() {
        assert!(!priority_allowed(0));
        assert!(priority_allowed(1) && priority_allowed(16) && priority_allowed(31));
        assert!(!priority_allowed(32) && !priority_allowed(-1));
        for step in [-16, -2, -1, 0, 1, 2, 16] {
            assert!(base_increment_allowed(step), "step {step}");
        }
        for step in [-17, -15, -3, 3, 15, 17, i32::MIN, i32::MAX] {
            assert!(!base_increment_allowed(step), "step {step}");
        }
    }

    fn change(base: u8, priority: u8, saturation: i8, increment: i32) -> (u8, u8, i8, i32) {
        let c = set_base_priority(8, base, priority, saturation, increment);
        (c.base, c.priority, c.saturation, c.was)
    }

    #[test]
    fn a_thread_at_its_base_follows_it() {
        assert_eq!(change(8, 8, 0, 1), (9, 9, 0, 0));
        assert_eq!(change(9, 9, 0, 0), (8, 8, 0, 1));
        assert_eq!(change(8, 8, 0, -2), (6, 6, 0, 0));
        assert_eq!(change(6, 6, 0, 2), (10, 10, 0, -2));
    }

    #[test]
    fn a_priority_set_apart_keeps_its_distance() {
        // Set to 9 over a base of 8, then the base goes up one: 10.
        assert_eq!(change(8, 9, 0, 1), (9, 10, 0, 0));
        // Set to 8 under a base of 9: counted from the base, 9, and
        // down one with it.
        assert_eq!(change(9, 8, 0, 0), (8, 8, 0, 1));
        // Kept within 1 to 15.
        assert_eq!(change(8, 15, 0, 2), (10, 15, 0, 0));
        assert_eq!(change(10, 1, 0, -2), (6, 6, 0, 2));
        // A thread taken into the real-time range comes back out.
        assert_eq!(change(8, 20, 0, 1), (9, 15, 0, 0));
    }

    #[test]
    fn saturating_steps_pin_the_thread() {
        assert_eq!(change(8, 9, 0, 16), (15, 15, 1, 0));
        assert_eq!(change(8, 9, 0, -16), (1, 1, -1, 0));
        // What it was at, while saturated: the saturating step.
        assert_eq!(change(15, 15, 1, 0), (8, 8, 0, 16));
        assert_eq!(change(1, 1, -1, 2), (10, 10, 0, -16));
    }

    #[test]
    fn the_base_stays_within_one_to_fifteen() {
        let high = set_base_priority(15, 15, 15, 0, 2);
        assert_eq!((high.base, high.priority), (15, 15));
        let low = set_base_priority(1, 1, 1, 0, -2);
        assert_eq!((low.base, low.priority), (1, 1));
    }

    #[test]
    fn typed_info_class_enums_and_policy_helpers() {
        for (raw, expected) in [
            (0, ProcessQuery::Basic),
            (1, ProcessQuery::QuotaLimits),
            (3, ProcessQuery::VmCounters),
            (4, ProcessQuery::Times),
            (7, ProcessQuery::DebugPort),
            (12, ProcessQuery::DefaultHardErrorMode),
            (18, ProcessQuery::PriorityClass),
            (20, ProcessQuery::HandleCount),
            (23, ProcessQuery::DeviceMap),
            (24, ProcessQuery::SessionInformation),
            (26, ProcessQuery::Wow64Information),
            (27, ProcessQuery::ImageFileName),
            (28, ProcessQuery::LuidDeviceMapsEnabled),
            (29, ProcessQuery::BreakOnTermination),
            (30, ProcessQuery::DebugObjectHandle),
            (31, ProcessQuery::DebugFlags),
            (34, ProcessQuery::ExecuteFlags),
            (36, ProcessQuery::Cookie),
            (37, ProcessQuery::ImageInformation),
            (43, ProcessQuery::ImageFileNameWin32),
            (45, ProcessQuery::GroupInformation),
            (49, ProcessQuery::ConsoleHostProcess),
            (52, ProcessQuery::MitigationPolicy),
            (61, ProcessQuery::ProtectionInformation),
            (71, ProcessQuery::RaiseOnInvalidHandleClose),
            (75, ProcessQuery::SubsystemInformation),
            (92, ProcessQuery::SequenceNumber),
        ] {
            assert_eq!(
                ProcessQuery::from_raw(raw),
                Some(expected),
                "ProcessQuery({raw})"
            );
        }
        assert_eq!(ProcessQuery::from_raw(999), None);

        for (raw, expected) in [
            (5, ProcessSet::BasePriority),
            (8, ProcessSet::ExceptionPort),
            (12, ProcessSet::DefaultHardErrorMode),
            (18, ProcessSet::PriorityClass),
            (23, ProcessSet::DeviceMap),
            (24, ProcessSet::SessionInformation),
            (25, ProcessSet::PriorityBoost),
            (29, ProcessSet::BreakOnTermination),
            (34, ProcessSet::ExecuteFlags),
            (35, ProcessSet::TlsInformation),
            (49, ProcessSet::ConsoleHostProcess),
            (52, ProcessSet::MitigationPolicy),
            (54, ProcessSet::FaultInformation),
            (68, ProcessSet::TelemetryCoverage),
            (71, ProcessSet::RaiseOnInvalidHandleClose),
        ] {
            assert_eq!(
                ProcessSet::from_raw(raw),
                Some(expected),
                "ProcessSet({raw})"
            );
        }
        assert_eq!(ProcessSet::from_raw(999), None);

        for (raw, expected) in [
            (0, ThreadQuery::Basic),
            (1, ThreadQuery::Times),
            (9, ThreadQuery::QuerySetWin32StartAddress),
            (12, ThreadQuery::AmILastThread),
            (16, ThreadQuery::IsIoPending),
            (17, ThreadQuery::HideFromDebugger),
            (18, ThreadQuery::IdealProcessor),
            (20, ThreadQuery::IsTerminated),
            (22, ThreadQuery::IoPriority),
            (24, ThreadQuery::PagePriority),
            (25, ThreadQuery::ActualBasePriority),
            (30, ThreadQuery::GroupInformation),
            (33, ThreadQuery::IdealProcessorEx),
            (38, ThreadQuery::NameInformation),
        ] {
            assert_eq!(
                ThreadQuery::from_raw(raw),
                Some(expected),
                "ThreadQuery({raw})"
            );
        }
        assert_eq!(ThreadQuery::from_raw(999), None);

        for (raw, expected) in [
            (THREAD_PRIORITY, ThreadSet::Priority),
            (THREAD_BASE_PRIORITY, ThreadSet::BasePriority),
            (THREAD_IMPERSONATION_TOKEN, ThreadSet::ImpersonationToken),
            (10, ThreadSet::ZeroTlsCell),
            (17, ThreadSet::HideFromDebugger),
            (18, ThreadSet::IdealProcessor),
            (22, ThreadSet::IoPriority),
            (24, ThreadSet::PagePriority),
            (25, ThreadSet::ActualBasePriority),
            (30, ThreadSet::GroupInformation),
            (33, ThreadSet::IdealProcessorEx),
            (38, ThreadSet::NameInformation),
        ] {
            assert_eq!(ThreadSet::from_raw(raw), Some(expected), "ThreadSet({raw})");
        }
        assert_eq!(ThreadSet::from_raw(999), None);

        assert_eq!(validate_priority_class([0, 0]), None);
        assert_eq!(validate_priority_class([0, 7]), None);
        assert_eq!(validate_priority_class([1, 2]), Some((0x0201, false)));
        assert_eq!(validate_priority_class([0, 4]), Some((0x0400, true)));

        assert!(mitigation_update_allowed(0b01, 0b11, true));
        assert!(!mitigation_update_allowed(0b11, 0b01, true));
        assert!(mitigation_update_allowed(0b11, 0b01, false));
    }
}
