//! Print the boot-start drivers of a SYSTEM hive, one per line:
//!
//! ```text
//! boot <service> <path relative to \Windows\>
//! ```
//!
//! It goes through `nk_lib::registry::regf`, the same code `nkload` reads a
//! flat or bundled SYSTEM hive with, so `tools/win10.py` copies into a boot
//! bundle exactly the drivers the loader will look for.

use nk_lib::registry::regf::Regf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path] = args.as_slice() else {
        eprintln!("usage: bootset <SYSTEM hive>");
        return ExitCode::from(2);
    };
    let file = match std::fs::read(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("bootset: {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let regf = match Regf::parse(&file) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("bootset: {path}: not a REGF hive: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = regf.for_each_boot_start_driver(|svc, rel| println!("boot {svc} {rel}")) {
        eprintln!("bootset: {path}: {e:?}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
