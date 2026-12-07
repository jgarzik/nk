//! Link `nkt` as a Windows native (`/subsystem:native`) x86-64 PE executable
//! whose entry point is `NtProcessStartup`, and generate the NT service table
//! from `kernel/svc/services.tsv` for `--syscall-storm`.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rustc-link-arg-bins=/entry:NtProcessStartup");
    println!("cargo:rustc-link-arg-bins=/subsystem:native");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let tsv_path = manifest_dir.join("../../kernel/svc/services.tsv");
    println!("cargo:rerun-if-changed={}", tsv_path.display());

    let tsv = fs::read_to_string(&tsv_path).expect("read kernel/svc/services.tsv");
    let mut out = String::new();
    out.push_str("pub struct StormSvc {\n");
    out.push_str("    pub nr: u32,\n");
    out.push_str("    pub name: &'static str,\n");
    out.push_str("    pub stack_args: u8,\n");
    out.push_str("}\n\n");
    out.push_str("pub const STORM_SERVICES: &[StormSvc] = &[\n");
    for line in tsv.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut cols = line.split('\t');
        let nr: u32 = cols.next().expect("service nr").parse().expect("u32 nr");
        let name = cols.next().expect("service name");
        let stack_args: u8 = cols
            .next()
            .expect("stack_args")
            .parse()
            .expect("u8 stack_args");
        writeln!(
            out,
            "    StormSvc {{ nr: {nr}, name: {name:?}, stack_args: {stack_args} }},"
        )
        .ok();
    }
    out.push_str("];\n");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out_dir.join("svc_storm_table.rs"), out).expect("write svc_storm_table.rs");
}
