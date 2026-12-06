//! The export table, one list per part of the kernel that implements
//! the routines: a new export goes in the list of the module it lives
//! in, a new part of the kernel adds a list here.

#![deny(unsafe_code)]

use super::Export;

mod cc;
mod ex;
mod fsrtl;
mod io;
mod ps;
mod rtl;
mod se;

/// Every remaining legacy list (being migrated to `kernel/export/defs/*.exp`).
pub(super) static ALL: &[&[Export]] = &[
    cc::EXPORTS,
    ex::EXPORTS,
    fsrtl::EXPORTS,
    io::EXPORTS,
    ps::EXPORTS,
    rtl::EXPORTS,
    se::EXPORTS,
];
