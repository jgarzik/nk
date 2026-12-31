//! Services of Windows that NK does not have, where the routine's own
//! contract has an answer for "not here": the answer is that one.

#![deny(unsafe_code)]

use crate::executive::exports as shim;
use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};
use nk_ntabi::status::{STATUS_INVALID_PARAMETER, STATUS_UNSUCCESSFUL};

pub(super) static GROUP: Group = Group {
    names: &["ex.shim-engine", "ex.secure-kernel"],
    run,
    manual: false,
};

fn shim_engine() -> Result<(), &'static str> {
    let shim = 0u64;
    let none = core::ptr::null();
    if shim::KseRegisterShim((&raw const shim).cast(), none, 0) != STATUS_UNSUCCESSFUL
        || shim::KseRegisterShim(none, none, 0) != STATUS_INVALID_PARAMETER
    {
        return Err("registering a shim was not answered as by an engine that is not running");
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    r.check("ex.shim-engine", shim_engine);
    r.check("ex.secure-kernel", || {
        if crate::executive::exports::VslGetSecurePciEnabled() != 0 {
            return Err("PCI devices were reported as guarded by a secure kernel");
        }
        Ok(())
    });
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
