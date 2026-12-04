//! The export table, one list per part of the kernel that implements
//! the routines: a new export goes in the list of the module it lives
//! in, a new part of the kernel adds a list here.

#![deny(unsafe_code)]

use super::Export;

mod alpc;
mod arch;
mod cc;
mod cm;
mod etw;
mod ex;
mod fsrtl;
mod hal;
mod io;
mod kd;
mod ke;
mod ldr;
mod mm;
mod ob;
mod own;
mod pnp;
mod po;
mod ps;
mod rtl;
mod se;
mod tm;
mod trap_io;
mod whea;

/// Every list.
pub(super) static ALL: &[&[Export]] = &[
    alpc::EXPORTS,
    arch::EXPORTS,
    cc::EXPORTS,
    cm::EXPORTS,
    etw::EXPORTS,
    ex::EXPORTS,
    fsrtl::EXPORTS,
    hal::EXPORTS,
    io::EXPORTS,
    kd::EXPORTS,
    ke::EXPORTS,
    ldr::EXPORTS,
    mm::EXPORTS,
    ob::EXPORTS,
    pnp::EXPORTS,
    po::EXPORTS,
    own::EXPORTS,
    ps::EXPORTS,
    rtl::EXPORTS,
    se::EXPORTS,
    tm::EXPORTS,
    trap_io::EXPORTS,
    whea::EXPORTS,
];
