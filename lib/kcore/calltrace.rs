//! The table behind `trace-image=<name>` (`kernel/debug/calltrace.rs`):
//! the system call each traced thread is in, and which of them have
//! lasted long enough to be written to the log.

/// Stack words kept for a call.
pub const DEPTH: usize = 48;
/// Threads whose calls are kept.
pub const THREADS: usize = 64;
/// How long a call lasts before it is written, in the 100 ns units of
/// the interrupt time.
pub const LONG: u64 = 5 * 10_000_000;
/// The least time between two checks for long calls.
pub const CHECK: u64 = 10_000_000;
/// Long calls handed out by one check.
pub const BATCH: usize = 4;

/// The call a thread is in, or the last it made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call {
    pub pid: usize,
    /// Zero for a free slot.
    pub tid: usize,
    pub number: u32,
    pub arguments: [u64; 4],
    /// The caller's stack pointer.
    pub sp: u64,
    /// The interrupt time it entered at.
    pub entered: u64,
    /// Whether it has been handed out as a long call.
    pub written: bool,
    /// The stack words that point into images, and where each image
    /// starts.
    pub words: [(u64, u64); DEPTH],
    pub depth: usize,
}

impl Call {
    /// A free slot.
    pub const NONE: Self = Self {
        pid: 0,
        tid: 0,
        number: 0,
        arguments: [0; 4],
        sp: 0,
        entered: 0,
        written: false,
        words: [(0, 0); DEPTH],
        depth: 0,
    };
}

/// The calls of up to [`THREADS`] threads.
pub struct Calls {
    calls: [Call; THREADS],
    /// The interrupt time of the last check for long calls.
    checked: u64,
}

impl Default for Calls {
    fn default() -> Self {
        Self::new()
    }
}

impl Calls {
    pub const fn new() -> Self {
        Self {
            calls: [Call::NONE; THREADS],
            checked: 0,
        }
    }

    /// Keep `call` as its thread's: in the thread's slot, else a free one,
    /// else that of the call entered longest ago.
    pub fn keep(&mut self, call: Call) {
        let slot = self
            .calls
            .iter()
            .position(|kept| kept.tid == call.tid)
            .or_else(|| self.calls.iter().position(|kept| kept.tid == 0))
            .or_else(|| {
                self.calls
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, kept)| kept.entered)
                    .map(|(at, _)| at)
            });
        if let Some(at) = slot {
            self.calls[at] = call;
        }
    }

    /// Up to [`BATCH`] calls that have lasted [`LONG`] at `now` and were
    /// not handed out before, with how many. Nothing if the last check
    /// was less than [`CHECK`] ago.
    pub fn long(&mut self, now: u64) -> ([Call; BATCH], usize) {
        let mut out = ([Call::NONE; BATCH], 0);
        if now.wrapping_sub(self.checked) < CHECK {
            return out;
        }
        self.checked = now;
        for kept in &mut self.calls {
            if out.1 == BATCH {
                break;
            }
            if kept.tid != 0 && !kept.written && now.wrapping_sub(kept.entered) >= LONG {
                kept.written = true;
                out.0[out.1] = *kept;
                out.1 += 1;
            }
        }
        out
    }

    /// Forget the call of a thread that is gone.
    pub fn forget(&mut self, tid: usize) {
        for kept in &mut self.calls {
            if kept.tid == tid {
                *kept = Call::NONE;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(tid: usize, number: u32, entered: u64) -> Call {
        Call {
            pid: 4,
            tid,
            number,
            entered,
            ..Call::NONE
        }
    }

    #[test]
    fn a_call_is_long_once_and_only_after_long() {
        let mut calls = Calls::new();
        calls.keep(call(8, 1, CHECK));
        assert_eq!(calls.long(CHECK + LONG - 1).1, 0);
        let (long, count) = calls.long(CHECK + LONG + CHECK);
        assert_eq!(count, 1);
        assert_eq!((long[0].tid, long[0].number), (8, 1));
        assert_eq!(calls.long(CHECK + LONG + 3 * CHECK).1, 0);
    }

    #[test]
    fn a_thread_s_next_call_replaces_its_last() {
        let mut calls = Calls::new();
        calls.keep(call(8, 1, CHECK));
        calls.keep(call(8, 2, 2 * CHECK));
        let (long, count) = calls.long(2 * CHECK + LONG);
        assert_eq!(count, 1);
        assert_eq!(long[0].number, 2);
        // Written once, the same thread's new call is new again.
        calls.keep(call(8, 3, 3 * CHECK + LONG));
        let (long, count) = calls.long(3 * CHECK + 2 * LONG);
        assert_eq!((count, long[0].number), (1, 3));
    }

    #[test]
    fn checks_are_at_least_check_apart() {
        let mut calls = Calls::new();
        calls.keep(call(8, 1, 0));
        calls.keep(call(12, 1, 0));
        assert_eq!(calls.long(LONG + CHECK).1, 2);
        calls.keep(call(16, 1, 0));
        assert_eq!(calls.long(LONG + CHECK + CHECK - 1).1, 0);
        assert_eq!(calls.long(LONG + 2 * CHECK).1, 1);
    }

    #[test]
    fn a_check_hands_out_a_batch_and_the_rest_next_time() {
        let mut calls = Calls::new();
        for tid in 1..=BATCH + 2 {
            calls.keep(call(tid * 4, 1, 0));
        }
        assert_eq!(calls.long(LONG + CHECK).1, BATCH);
        assert_eq!(calls.long(LONG + 2 * CHECK).1, 2);
    }

    #[test]
    fn a_full_table_gives_up_its_oldest_call() {
        let mut calls = Calls::new();
        for tid in 1..=THREADS {
            calls.keep(call(tid * 4, 1, CHECK + tid as u64));
        }
        calls.keep(call(4 * (THREADS + 1), 9, 2 * CHECK));
        let mut seen = [0usize; THREADS + 1];
        let mut count = 0;
        let mut now = 2 * CHECK + LONG + THREADS as u64;
        loop {
            let (long, n) = calls.long(now);
            if n == 0 {
                break;
            }
            for one in &long[..n] {
                seen[count] = one.tid;
                count += 1;
            }
            now += CHECK;
        }
        assert_eq!(count, THREADS);
        assert!(!seen[..count].contains(&4));
        assert!(seen[..count].contains(&(4 * (THREADS + 1))));
    }

    #[test]
    fn a_forgotten_thread_has_no_call() {
        let mut calls = Calls::new();
        calls.keep(call(8, 1, 0));
        calls.forget(8);
        assert_eq!(calls.long(LONG + CHECK).1, 0);
    }
}
