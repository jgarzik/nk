//! The errata manager: rules about the machine's flaws, which drivers
//! supply facts for (providers) and ask about (clients).
//!
//! Windows reads its database from an errata file at boot. NK reads
//! none and applies no errata (`nk_executive::em`): the entry types and
//! callbacks of its database are those providers register, and every
//! rule a client asks about is reported as defined and not applying,
//! which is what Windows says of a rule whose conditions do not hold on
//! the machine. Each rule asked about is logged once. With no rule to
//! evaluate, nothing calls a provider's callbacks.

#![allow(non_snake_case)]

pub(super) use crate::kcore::{Rank, SpinLock};
pub(super) use crate::object::object::ObRef;
use alloc::vec::Vec;
use nk_executive::em::{self, Database};
pub(super) use nk_ntabi::ex::GUID;
pub(super) use nk_ntabi::status::NTSTATUS;

/// Windows' pool tag for a provider.
pub(super) const TAG: u32 = u32::from_le_bytes(*b"EMpr");

pub(super) static DATABASE: SpinLock<Database> = SpinLock::new(Rank::TableLeaf, Database::new());

/// A registered provider: what its handle points to. It holds a
/// reference to the provider's driver object.
pub(super) struct Provider {
    pub(super) registration: u64,
    pub(super) _driver: ObRef<nk_ntabi::io::DRIVER_OBJECT>,
}

/// A vector with room for `count` items, or none for want of memory.
pub(super) fn room<T>(count: u32) -> Option<Vec<T>> {
    let mut items = Vec::new();
    items.try_reserve_exact(count as usize).ok()?;
    Some(items)
}

/// Answer a client's question about `rule`, into `state`.
///
/// # Safety
/// `rule` is null or points to a GUID; `state` is null or points to
/// room for a `u32`.
pub(super) unsafe fn answer(rule: *const GUID, state: *mut u32, complete: bool) -> NTSTATUS {
    let (status, new_state) = em::rule(complete);
    if let Some(new_state) = new_state {
        // SAFETY: a complete question has both.
        let rule = unsafe { rule.read_unaligned() };
        if DATABASE.lock().first_asked(&rule) {
            kprintln!(
                "em: rule {{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}} asked for: NK has no errata database, so it does not apply",
                rule.Data1,
                rule.Data2,
                rule.Data3,
                rule.Data4[0],
                rule.Data4[1],
                rule.Data4[2],
                rule.Data4[3],
                rule.Data4[4],
                rule.Data4[5],
                rule.Data4[6],
                rule.Data4[7]
            );
        }
        // SAFETY: as above.
        unsafe { state.write_unaligned(new_state) };
    }
    status
}

#[cfg(feature = "selftest")]
/// For the self-tests: the routine registered for a callback, and how
/// many providers supply an entry type.
pub(crate) fn registered(callback: &GUID, entry: &GUID) -> (Option<usize>, usize) {
    let database = DATABASE.lock();
    (
        database.callback(callback).map(|(function, _)| function),
        database.suppliers(entry),
    )
}
