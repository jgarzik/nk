//! One-time initialisation (`RTL_RUN_ONCE`): the word behind
//! [`RtlRunOnceExecuteOnce`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunonceexecuteonce).
//!
//! The word is zero until the initialisation is first asked for. Its
//! low two bits are its state, as Windows names them; once it is done
//! the rest is the context the initialisation left, which is why a
//! context's low two bits must be clear.
//!
//! While one thread runs the initialisation the word is [`RUNNING`].
//! Windows chains the threads waiting for it through the rest of the
//! word; NK's wait in the kernel's own way and leave the rest zero.

use core::sync::atomic::{AtomicUsize, Ordering};

/// The state bits of the word.
pub const STATE: usize = 3;
/// Nothing has been asked for: the whole word is zero.
pub const NEW: usize = 0;
/// A thread is running the initialisation synchronously.
pub const RUNNING: usize = 1;
/// Done: the rest of the word is the context.
pub const DONE: usize = 2;
/// One or more threads are running the initialisation asynchronously.
pub const ASYNC: usize = 3;

/// What a thread that wants the initialisation done finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Begin {
    /// Done already, with this context.
    Done(usize),
    /// Nobody has begun: store [`RUNNING`] or [`ASYNC`], if the word is
    /// still [`NEW`], and run it.
    Run,
    /// Another thread is running it synchronously: wait, and look again.
    Wait,
    /// One or more threads are running it asynchronously.
    Async,
}

/// Outcome of one atomic step of `RtlRunOnceBeginInitialize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeginStep {
    /// Already completed with this context.
    Done(usize),
    /// Caller must run initialisation and call `RtlRunOnceComplete`.
    Pending,
    /// Caller must wait and retry (synchronous init owned by another thread).
    Wait,
    /// `CHECK_ONLY` saw an uninitialised or in-progress word.
    NotReady,
    /// Illegal state transition (e.g. mixing sync and async init).
    Invalid,
}

/// Outcome of `RtlRunOnceComplete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompleteResult {
    /// Completion (or failure rollback) succeeded.
    Ok,
    /// Async completion raced and another thread already completed the word.
    AlreadyDone,
    /// Context has low state bits set and cannot be encoded.
    BadContext,
    /// Word was not in a legal state for the requested completion flags.
    Invalid,
}

/// What the word says to a thread that wants the initialisation done.
pub fn begin(word: usize) -> Begin {
    match word & STATE {
        DONE => Begin::Done(word & !STATE),
        ASYNC => Begin::Async,
        _ if word == NEW => Begin::Run,
        _ => Begin::Wait,
    }
}

/// The word of an initialisation that succeeded and left `context`;
/// `None` if the context's low two bits are not clear, which the
/// routine cannot record.
pub fn done(context: usize) -> Option<usize> {
    (context & STATE == 0).then_some(context | DONE)
}

/// Perform one atomic step of `RtlRunOnceBeginInitialize`.
pub fn step_begin(word: &AtomicUsize, check_only: bool, async_init: bool) -> BeginStep {
    if check_only && async_init {
        return BeginStep::Invalid;
    }
    loop {
        let cur = word.load(Ordering::Acquire);
        match begin(cur) {
            Begin::Done(ctx) => return BeginStep::Done(ctx),
            Begin::Run => {
                if check_only {
                    return BeginStep::NotReady;
                }
                let next = if async_init { ASYNC } else { RUNNING };
                if word
                    .compare_exchange(NEW, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return BeginStep::Pending;
                }
            }
            Begin::Wait => {
                if check_only {
                    return BeginStep::NotReady;
                }
                if async_init {
                    return BeginStep::Invalid;
                }
                return BeginStep::Wait;
            }
            Begin::Async => {
                if check_only {
                    return BeginStep::NotReady;
                }
                if async_init {
                    return BeginStep::Pending;
                }
                return BeginStep::Invalid;
            }
        }
    }
}

/// Atomically complete or abort an `RTL_RUN_ONCE` initialisation.
pub fn complete(
    word: &AtomicUsize,
    async_init: bool,
    failed: bool,
    context: usize,
) -> CompleteResult {
    if async_init && failed {
        return CompleteResult::Invalid;
    }
    if failed {
        return match word.compare_exchange(RUNNING, NEW, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => CompleteResult::Ok,
            Err(_) => CompleteResult::Invalid,
        };
    }
    let Some(target) = done(context) else {
        return CompleteResult::BadContext;
    };
    if async_init {
        match word.compare_exchange(ASYNC, target, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => CompleteResult::Ok,
            Err(cur) if matches!(begin(cur), Begin::Done(_)) => CompleteResult::AlreadyDone,
            Err(_) => CompleteResult::Invalid,
        }
    } else {
        match word.compare_exchange(RUNNING, target, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => CompleteResult::Ok,
            Err(_) => CompleteResult::Invalid,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_word_goes_from_new_to_running_to_done() {
        assert_eq!(begin(NEW), Begin::Run);
        assert_eq!(begin(RUNNING), Begin::Wait);
        assert_eq!(begin(ASYNC), Begin::Async);
        assert_eq!(begin(done(0).unwrap()), Begin::Done(0));
        assert_eq!(begin(done(0x1000).unwrap()), Begin::Done(0x1000));
        assert_eq!(
            begin(done(0xFFFF_8000_0000_1234 & !3).unwrap()),
            Begin::Done(0xFFFF_8000_0000_1234 & !3)
        );
        assert_eq!(begin(0x1001), Begin::Wait);
    }

    #[test]
    fn a_context_needs_its_low_two_bits_clear() {
        assert_eq!(done(0), Some(DONE));
        assert_eq!(done(8), Some(10));
        assert_eq!(done(1), None);
        assert_eq!(done(2), None);
        assert_eq!(done(0x1003), None);
    }

    #[test]
    fn async_race_allows_only_one_completer_and_never_clobbers_done() {
        let word = AtomicUsize::new(NEW);
        // Two concurrent async initializers both get Pending and record ASYNC.
        assert_eq!(step_begin(&word, false, true), BeginStep::Pending);
        assert_eq!(word.load(Ordering::Acquire), ASYNC);
        assert_eq!(step_begin(&word, false, true), BeginStep::Pending);
        // A synchronous caller cannot collide with an async initializer.
        assert_eq!(step_begin(&word, false, false), BeginStep::Invalid);
        // Check-only sees not ready while async is in flight.
        assert_eq!(step_begin(&word, true, false), BeginStep::NotReady);
        // First async completer wins atomically.
        assert_eq!(complete(&word, true, false, 0x2000), CompleteResult::Ok);
        assert_eq!(word.load(Ordering::Acquire), 0x2000 | DONE);
        // Second async completer loses and cannot overwrite the published context.
        assert_eq!(
            complete(&word, true, false, 0x4000),
            CompleteResult::AlreadyDone
        );
        assert_eq!(word.load(Ordering::Acquire), 0x2000 | DONE);
        // Subsequent begin sees Done(0x2000).
        assert_eq!(step_begin(&word, false, true), BeginStep::Done(0x2000));
        assert_eq!(step_begin(&word, true, false), BeginStep::Done(0x2000));
        // Failure complete cannot reset an already-completed word.
        assert_eq!(complete(&word, false, true, 0), CompleteResult::Invalid);
        assert_eq!(word.load(Ordering::Acquire), 0x2000 | DONE);
    }

    #[test]
    fn sync_init_rejects_async_begin_and_supports_failure_rollback() {
        let word = AtomicUsize::new(NEW);
        assert_eq!(step_begin(&word, false, false), BeginStep::Pending);
        assert_eq!(word.load(Ordering::Acquire), RUNNING);
        // Async begin while sync owns the word is rejected.
        assert_eq!(step_begin(&word, false, true), BeginStep::Invalid);
        // Second sync caller waits.
        assert_eq!(step_begin(&word, false, false), BeginStep::Wait);
        // Async complete on sync-owned word is rejected.
        assert_eq!(
            complete(&word, true, false, 0x1000),
            CompleteResult::Invalid
        );
        // Sync failure transitions RUNNING -> NEW atomically.
        assert_eq!(complete(&word, false, true, 0), CompleteResult::Ok);
        assert_eq!(word.load(Ordering::Acquire), NEW);
        // Double failure is rejected.
        assert_eq!(complete(&word, false, true, 0), CompleteResult::Invalid);
        // Next sync begin succeeds and completes.
        assert_eq!(step_begin(&word, false, false), BeginStep::Pending);
        assert_eq!(complete(&word, false, false, 0x3000), CompleteResult::Ok);
        assert_eq!(step_begin(&word, false, false), BeginStep::Done(0x3000));
    }

    #[test]
    fn invalid_flag_combinations_check_only_and_bad_context() {
        let word = AtomicUsize::new(NEW);
        // CHECK_ONLY combined with ASYNC is rejected.
        assert_eq!(step_begin(&word, true, true), BeginStep::Invalid);
        // CHECK_ONLY on NEW returns NotReady without mutating state.
        assert_eq!(step_begin(&word, true, false), BeginStep::NotReady);
        assert_eq!(word.load(Ordering::Acquire), NEW);
        // Completing sync on NEW fails as Invalid.
        assert_eq!(
            complete(&word, false, false, 0x1000),
            CompleteResult::Invalid
        );
        // ASYNC + FAILED is rejected.
        assert_eq!(complete(&word, true, true, 0), CompleteResult::Invalid);

        // Move to RUNNING; CHECK_ONLY sees NotReady and misaligned context is rejected.
        assert_eq!(step_begin(&word, false, false), BeginStep::Pending);
        assert_eq!(step_begin(&word, true, false), BeginStep::NotReady);
        assert_eq!(
            complete(&word, false, false, 0x1001),
            CompleteResult::BadContext
        );
        assert_eq!(
            complete(&word, false, false, 0x1002),
            CompleteResult::BadContext
        );
        assert_eq!(word.load(Ordering::Acquire), RUNNING);
    }
}
