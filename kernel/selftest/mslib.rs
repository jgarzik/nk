//! Microsoft's export drivers, unmodified, from Windows 10: libraries
//! other drivers import from. Each is loaded the way an importer's
//! load brings it in: mapped, bound to NK's exports, its
//! `DllInitialize` called; then given up again, which calls its
//! `DllUnload` and unloads it. Every name it asks for with
//! `MmGetSystemRoutineAddress` must be there, or it would take a path
//! it does not take on Windows.

use super::resources;
use crate::export;
use crate::lib::bootinfo::BootInfo;
use crate::loader::{self, TestImporter};
use crate::test::{Group, Report};

pub(super) static GROUP: Group = Group {
    names: &["ms.wpprecorder", "ms.wmilib", "ms.msrpc"],
    run,
    manual: false,
};

/// Load `file` as a library and unload it again.
fn library(file: &str) -> Result<(), &'static str> {
    let before = resources();
    let absent = export::absent_lookups();
    let importer = TestImporter::of(file)
        .map_err(|_| "the library did not load, or its DllInitialize failed")?;
    if loader::module_named(file).is_none() {
        return Err("the library is not among the loaded images");
    }
    if export::absent_lookups() != absent {
        return Err("the library asked by name for a routine NK does not export");
    }
    drop(importer);
    if loader::module_named(file).is_some() {
        return Err("the library stayed loaded: it has no DllUnload, or its DllUnload failed");
    }
    if resources() != before {
        return Err("loading and unloading the library left something behind");
    }
    Ok(())
}

/// Report on the library in `file`, if it is among the boot files.
fn report(r: &mut Report, name: &str, file: &str) {
    if loader::boot_file(file).is_none() {
        r.skip(name, format_args!("module {file} not provided"));
    } else {
        r.check(name, || library(file));
    }
}

fn run(r: &mut Report, _: &BootInfo) {
    report(r, "ms.wpprecorder", "wpprecorder.sys");
    report(r, "ms.wmilib", "wmilib.sys");
    report(r, "ms.msrpc", "msrpc.sys");
}

pub(super) static KDCOM: Group = Group {
    names: &["ms.kdcom"],
    run: run_kdcom,
    manual: true,
};

fn kdcom_load() -> Result<(), &'static str> {
    // Verify `atol` directly (the CRT export required by `kdcom.dll`).
    // SAFETY: static NUL-terminated ASCII strings.
    unsafe {
        if crate::rtl::exports::atol(c"  -42x".as_ptr().cast()) != -42
            || crate::rtl::exports::atol(c"115200".as_ptr().cast()) != 115200
            || crate::rtl::exports::atol(core::ptr::null()) != 0
        {
            return Err("atol returned wrong result");
        }
    }
    let absent = export::absent_lookups();
    let _importer =
        TestImporter::of("kdcom.dll").map_err(|_| "kdcom.dll failed to load or bind imports")?;
    if loader::module_named("kdcom.dll").is_none() {
        return Err("kdcom.dll is not among the loaded modules");
    }
    if export::absent_lookups() != absent {
        return Err("kdcom.dll asked by name for a routine NK does not export");
    }
    Ok(())
}

fn run_kdcom(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if loader::boot_file("kdcom.dll").is_none() {
        r.skip("ms.kdcom", format_args!("module kdcom.dll not provided"));
    } else {
        r.check("ms.kdcom", kdcom_load);
    }
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP, &KDCOM];
