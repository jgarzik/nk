//! Link `nkwin` as a Windows GUI (`/subsystem:windows`, SubSystemType = 2)
//! x86-64 PE executable so `smss.exe` registers Session 0 with `csrss.exe` via
//! `SbCreateSession` before launching it as `wininit.exe`.

fn main() {
    println!("cargo:rustc-link-arg-bins=/entry:mainCRTStartup");
    println!("cargo:rustc-link-arg-bins=/subsystem:windows");
}
