//! Dependencies between devices, as drivers state them
//! (`IoReserveDependency`, `IoResolveDependency`, `IoSetDependency`).
//! The rules are `nk_pnp::depend`; what follows from them here is that
//! a device's drivers are not added while a device it depends on has
//! not started ([`blocked`]).

#![allow(non_snake_case)]
#![deny(unsafe_code)]

pub(super) use super::node::{self, State};
pub(super) use crate::kcore::{Rank, SpinLock};
use nk_pnp::depend::Dependencies;

pub(super) static DEPENDENCIES: SpinLock<Dependencies> =
    SpinLock::new(Rank::TableLeaf, Dependencies::new());

/// Whether the device `pdo` waits for a device it depends on: one that
/// no device has been bound to yet, or one that is not started.
pub(crate) fn blocked(pdo: usize) -> bool {
    let providers = DEPENDENCIES.lock().providers(pdo);
    providers.into_iter().any(|provider| match provider {
        None => true,
        Some(device) => node::with(device, |node| node.state() == State::Started) != Some(true),
    })
}

/// The device `pdo` is gone.
pub(crate) fn forget(pdo: usize) {
    DEPENDENCIES.lock().forget(pdo);
}
