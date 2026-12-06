//! The export table, one list per part of the kernel that implements
//! the routines: a new export goes in the list of the module it lives
//! in, a new part of the kernel adds a list here.

#![deny(unsafe_code)]

use super::Export;

mod alpc;
mod cc;
mod cm;
mod etw;
mod ex;
mod fsrtl;
mod hal;
mod io;
mod kd;
mod ke;
mod mm;
mod ob;
mod pnp;
mod po;
mod ps;
mod rtl;
mod se;
mod tm;
mod whea;

/// Every remaining legacy list (being migrated to `kernel/export/defs/*.exp`).
pub(super) static ALL: &[&[Export]] = &[
    alpc::EXPORTS,
    cc::EXPORTS,
    cm::EXPORTS,
    etw::EXPORTS,
    ex::EXPORTS,
    fsrtl::EXPORTS,
    hal::EXPORTS,
    io::EXPORTS,
    kd::EXPORTS,
    ke::EXPORTS,
    mm::EXPORTS,
    ob::EXPORTS,
    pnp::EXPORTS,
    po::EXPORTS,
    ps::EXPORTS,
    rtl::EXPORTS,
    se::EXPORTS,
    tm::EXPORTS,
    whea::EXPORTS,
];
