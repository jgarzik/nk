//! What threads ask of the system's idleness
//! ([`SetThreadExecutionState`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setthreadexecutionstate)),
//! and what the system's own execution state is for it.

/// The system must not go to sleep for being idle.
pub const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
/// The display must not be turned off for being idle.
pub const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
/// The request holds until the thread makes another.
pub const ES_CONTINUOUS: u32 = 0x8000_0000;

/// How many threads hold each request.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Demands {
    system: u32,
    display: u32,
}

impl Demands {
    pub const fn new() -> Self {
        Self {
            system: 0,
            display: 0,
        }
    }

    /// A thread's state goes from `old` to `new`. Only a continuous state
    /// is held; any other resets the idle timers once and is over.
    pub fn change(&mut self, old: u32, new: u32) {
        for (count, flag) in [
            (&mut self.system, ES_SYSTEM_REQUIRED),
            (&mut self.display, ES_DISPLAY_REQUIRED),
        ] {
            if holds(new, flag) {
                *count = count.saturating_add(1);
            }
            if holds(old, flag) {
                *count = count.saturating_sub(1);
            }
        }
    }

    /// The system's execution state: every request some thread holds.
    pub fn state(&self) -> u32 {
        let mut state = 0;
        if self.system != 0 {
            state |= ES_SYSTEM_REQUIRED;
        }
        if self.display != 0 {
            state |= ES_DISPLAY_REQUIRED;
        }
        state
    }
}

const fn holds(state: u32, flag: u32) -> bool {
    state & ES_CONTINUOUS != 0 && state & flag != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const REST: u32 = ES_CONTINUOUS;
    const BOTH: u32 = ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED;

    #[test]
    fn a_request_holds_until_the_last_thread_drops_it() {
        let mut demands = Demands::new();
        demands.change(REST, BOTH);
        demands.change(REST, ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
        assert_eq!(demands.state(), ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
        demands.change(BOTH, REST);
        assert_eq!(demands.state(), ES_SYSTEM_REQUIRED);
        demands.change(ES_CONTINUOUS | ES_SYSTEM_REQUIRED, REST);
        assert_eq!(demands, Demands::new());
    }

    #[test]
    fn a_request_repeated_counts_once() {
        let mut demands = Demands::new();
        demands.change(REST, BOTH);
        demands.change(BOTH, BOTH);
        demands.change(BOTH, REST);
        assert_eq!(demands.state(), 0);
    }

    #[test]
    fn a_request_that_is_not_continuous_is_not_held() {
        let mut demands = Demands::new();
        demands.change(REST, ES_SYSTEM_REQUIRED);
        assert_eq!(demands.state(), 0);
        demands.change(ES_SYSTEM_REQUIRED, REST);
        assert_eq!(demands.state(), 0);
    }
}
