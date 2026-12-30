//! Who waits at a keyed event, and who meets whom.
//!
//! A keyed event has no state of its own. A thread that waits and a thread
//! that releases meet at a key, a number both give: the first to come stands
//! in line until the other does. Of several that wait the first in line goes
//! first. A key means nothing outside the place it was given in (a process),
//! so equal keys of two places are two keys.

use alloc::collections::VecDeque;

/// Which of the two a thread is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// `NtWaitForKeyedEvent`.
    Waits,
    /// `NtReleaseKeyedEvent`.
    Releases,
}

/// What two threads have to have in common to meet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    /// The process the key is of.
    pub place: usize,
    pub value: usize,
}

struct Standing<W> {
    ticket: u64,
    side: Side,
    key: Key,
    who: W,
}

/// What came of [`Line::come`].
#[derive(Debug, PartialEq, Eq)]
pub enum Came<W> {
    /// This one of the other side was there, and has left the line.
    Met(W),
    /// Nobody was: the newcomer stands in line, with this ticket.
    Stands(u64),
}

/// There was no memory for one more in the line.
#[derive(Debug, PartialEq, Eq)]
pub struct NoMemory;

/// Everybody who stands at one keyed event.
pub struct Line<W> {
    standing: VecDeque<Standing<W>>,
    next: u64,
}

impl<W> Line<W> {
    pub const fn new() -> Self {
        Self {
            standing: VecDeque::new(),
            next: 0,
        }
    }

    /// `who` comes to do `side` at `key`.
    pub fn come(&mut self, side: Side, key: Key, who: W) -> Result<Came<W>, NoMemory> {
        let other = self
            .standing
            .iter()
            .position(|s| s.side != side && s.key == key);
        if let Some(met) = other.and_then(|at| self.take(at)) {
            return Ok(Came::Met(met.who));
        }
        self.standing.try_reserve(1).map_err(|_| NoMemory)?;
        let ticket = self.next;
        self.next = self.next.wrapping_add(1);
        self.standing.push_back(Standing {
            ticket,
            side,
            key,
            who,
        });
        Ok(Came::Stands(ticket))
    }

    /// Whoever has `ticket` gives up. `false` if it is too late: somebody
    /// has met it.
    pub fn leave(&mut self, ticket: u64) -> bool {
        let at = self.standing.iter().position(|s| s.ticket == ticket);
        at.and_then(|at| self.take(at)).is_some()
    }

    /// Take the one at `at` out. An empty line has no memory: a keyed event
    /// may be there for good.
    fn take(&mut self, at: usize) -> Option<Standing<W>> {
        let gone = self.standing.remove(at);
        if self.standing.is_empty() {
            self.standing = VecDeque::new();
        }
        gone
    }
}

impl<W> Default for Line<W> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Side::{Releases, Waits};

    fn key(place: usize, value: usize) -> Key {
        Key { place, value }
    }

    #[test]
    fn the_first_that_waits_goes_first() {
        let mut line = Line::new();
        for who in ["a", "b"] {
            assert!(matches!(
                line.come(Waits, key(1, 8), who),
                Ok(Came::Stands(_))
            ));
        }
        assert_eq!(line.come(Releases, key(1, 8), "x"), Ok(Came::Met("a")));
        assert_eq!(line.come(Releases, key(1, 8), "x"), Ok(Came::Met("b")));
        assert!(matches!(
            line.come(Releases, key(1, 8), "x"),
            Ok(Came::Stands(_))
        ));
        assert_eq!(line.come(Waits, key(1, 8), "c"), Ok(Came::Met("x")));
    }

    #[test]
    fn another_key_or_another_place_is_not_met() {
        let mut line = Line::new();
        assert!(line.come(Waits, key(1, 8), "a").is_ok());
        for elsewhere in [key(1, 16), key(2, 8)] {
            let Ok(Came::Stands(ticket)) = line.come(Releases, elsewhere, "x") else {
                panic!("met somebody at another key");
            };
            assert!(line.leave(ticket));
        }
        assert_eq!(line.come(Releases, key(1, 8), "x"), Ok(Came::Met("a")));
    }

    #[test]
    fn whoever_was_met_cannot_leave() {
        let mut line = Line::new();
        let Ok(Came::Stands(ticket)) = line.come(Waits, key(1, 8), "a") else {
            panic!("the line was empty");
        };
        assert_eq!(line.come(Releases, key(1, 8), "x"), Ok(Came::Met("a")));
        assert!(!line.leave(ticket));
    }

    #[test]
    fn an_empty_line_has_no_memory() {
        let mut line = Line::default();
        let Ok(Came::Stands(ticket)) = line.come(Waits, key(1, 8), "a") else {
            panic!("the line was empty");
        };
        assert!(line.leave(ticket));
        assert_eq!(line.standing.capacity(), 0);
    }
}
