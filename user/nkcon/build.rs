//! Link `nkcon` as a Windows GUI (`/subsystem:windows`, SubSystemType = 2)
//! x86-64 PE executable. Staged as both Session 0 `wininit.exe` (dormant
//! waiter) and Session 1 `Setup\CmdLine` (`nkcon.exe --session1`) launched by
//! unmodified Windows 10 `winlogon.exe`.

fn main() {
    println!("cargo:rustc-link-arg-bins=/entry:mainCRTStartup");
    println!("cargo:rustc-link-arg-bins=/subsystem:windows");
}
