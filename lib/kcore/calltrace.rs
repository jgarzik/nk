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
/// Calls of a thread that are written after one that is always written:
/// what the thread did next.
pub const FOLLOW: u8 = 12;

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
    /// How many of the thread's calls after this one are still to be
    /// written.
    pub follow: u8,
    /// Whether a line was written as it entered, so one is written for
    /// what it returns.
    pub shown: bool,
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
        follow: 0,
        shown: false,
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
    ///
    /// A call with [`Call::follow`] set has the thread's next calls
    /// written, that many: `true` if `call` is one of those. It then
    /// carries what is left of the count.
    pub fn keep(&mut self, mut call: Call) -> bool {
        let mut following = false;
        call.shown = call.follow > 0;
        if let Some(last) = self.calls.iter().find(|kept| kept.tid == call.tid)
            && call.follow == 0
            && last.follow > 0
        {
            call.follow = last.follow - 1;
            call.shown = true;
            following = true;
        }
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
        following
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

    /// Whether the call the thread is in had a line written as it
    /// entered. Asked once, as the call returns.
    pub fn shown(&mut self, tid: usize) -> bool {
        self.calls
            .iter_mut()
            .find(|kept| kept.tid == tid)
            .is_some_and(|kept| core::mem::take(&mut kept.shown))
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

/// Whether a process whose `EPROCESS.ImageFileName` is `held` runs the
/// image `asked` for, a name in lower case padded with NULs. The field
/// keeps one byte less than its size of a name and ends it with a NUL, so
/// a longer name is known by that many characters.
pub fn same_image<const N: usize>(held: &[u8; N], asked: &[u8]) -> bool {
    held[..N.saturating_sub(1)]
        .iter()
        .zip(asked)
        .all(|(have, want)| have.to_ascii_lowercase() == *want)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `EPROCESS.ImageFileName` holds of `name`.
    fn held(name: &str) -> [u8; 15] {
        let mut field = [0u8; 15];
        for (to, from) in field.iter_mut().zip(name.bytes().take(14)) {
            *to = from;
        }
        field
    }

    /// The option as the kernel keeps it.
    fn asked(name: &str) -> [u8; 32] {
        let mut option = [0u8; 32];
        for (to, from) in option.iter_mut().zip(name.bytes()) {
            *to = from.to_ascii_lowercase();
        }
        option
    }

    #[test]
    fn an_image_is_known_by_what_the_process_keeps_of_its_name() {
        assert!(same_image(&held("LogonUI.exe"), &asked("logonui.exe")));
        assert!(same_image(&held("svchost.exe"), &asked("SVCHOST.EXE")));
        assert!(!same_image(&held("svchost.exe"), &asked("svchost")));
        assert!(!same_image(&held("svchost.exe"), &asked("svchost.exe2")));
        assert!(!same_image(&held("dwm.exe"), &asked("adwm.exe")));
        // Fourteen characters fill the field; longer names are cut there.
        assert!(same_image(
            &held("fontdrvhost.ex"),
            &asked("fontdrvhost.ex")
        ));
        assert!(same_image(
            &held("fontdrvhost.exe"),
            &asked("fontdrvhost.exe")
        ));
        assert!(same_image(
            &held("SearchIndexer.exe"),
            &asked("searchindexer.exe")
        ));
        assert!(!same_image(
            &held("SearchIndexer.exe"),
            &asked("searchindexes.exe")
        ));
    }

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
    fn the_calls_after_a_followed_one_are_marked_and_no_more() {
        let mut calls = Calls::new();
        assert!(!calls.keep(call(8, 1, 0)));
        let told = Call {
            follow: 2,
            ..call(8, 2, 1)
        };
        assert!(!calls.keep(told));
        // Another thread's calls are not this thread's next ones.
        assert!(!calls.keep(call(12, 3, 2)));
        assert!(calls.keep(call(8, 4, 3)));
        assert!(calls.keep(call(8, 5, 4)));
        assert!(!calls.keep(call(8, 6, 5)));
        // A followed call among the next ones starts the count again.
        assert!(!calls.keep(Call {
            follow: 1,
            ..call(8, 7, 6)
        }));
        assert!(calls.keep(call(8, 8, 7)));
        assert!(!calls.keep(call(8, 9, 8)));
    }

    #[test]
    fn a_followed_call_and_the_next_ones_are_shown_once() {
        let mut calls = Calls::new();
        calls.keep(call(8, 1, 0));
        assert!(!calls.shown(8));
        calls.keep(Call {
            follow: 1,
            ..call(8, 2, 1)
        });
        assert!(calls.shown(8));
        assert!(!calls.shown(8));
        calls.keep(call(8, 3, 2));
        assert!(calls.shown(8));
        calls.keep(call(8, 4, 3));
        assert!(!calls.shown(8));
        assert!(!calls.shown(12));
    }

    #[test]
    fn a_forgotten_thread_has_no_call() {
        let mut calls = Calls::new();
        calls.keep(call(8, 1, 0));
        calls.forget(8);
        assert_eq!(calls.long(LONG + CHECK).1, 0);
    }
}
