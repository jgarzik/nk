//! Pure Kernel Transaction Manager (KTM) 2-Phase Commit (2PC) state machine.
//!
//! No kernel locks, objects, or pool behind this crate so every phase
//! transition, quorum rule, vote-abort, and read-only optimization is verified
//! by host unit tests.

#![forbid(unsafe_code)]

pub mod log;
pub mod state;
