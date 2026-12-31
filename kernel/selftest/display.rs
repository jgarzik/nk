//! WDDM display stack bring-up proof: UEFI GOP handoff, `SystemBootGraphicsInformation`
//! (class 126), `watchdog.sys`, `dxgkrnl.sys`, `BasicDisplay.sys` (bound to QEMU
//! `-vga std` `PCI\CC_0300`), and `BasicRender.sys` (`ROOT\BasicRender`).

use crate::io::driver;
use crate::lib::bootinfo::BootInfo;
use crate::loader;
use crate::pnp::node::{self, State};
use crate::syscall::zw::{ZwQuerySystemInformation, ZwSetSystemInformation};
use crate::test::{Group, Report};
use alloc::vec::Vec;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::STATUS_SUCCESS;
use nk_ntabi::sysinfo::{SYSTEM_BOOT_GRAPHICS_INFORMATION, SYSTEM_BOOT_GRAPHICS_INFORMATION_CLASS};

pub(super) static GROUP: Group = Group {
    names: &[
        "display.gop",
        "display.stack",
        "display.condrv",
        "display.win32k",
    ],
    run,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[&GROUP];

fn run(r: &mut Report, info: &BootInfo) {
    // 1. Verify UEFI GOP framebuffer handoff and SystemBootGraphicsInformation (class 126).
    let fb = info.framebuffer;
    if !fb.is_present() {
        r.fail(
            "display.gop",
            format_args!("no UEFI GOP framebuffer handed off in BootInfo"),
        );
    } else {
        let mut bg = SYSTEM_BOOT_GRAPHICS_INFORMATION {
            FrameBuffer: 0,
            Width: 0,
            Height: 0,
            PixelStride: 0,
            Flags: 0,
            Format: 0,
            DisplayRotation: 0,
        };
        let mut ret = 0u32;
        // SAFETY: valid kernel pointers for class 126 query.
        let st = unsafe {
            ZwQuerySystemInformation(
                SYSTEM_BOOT_GRAPHICS_INFORMATION_CLASS,
                (&raw mut bg).cast(),
                size_of::<SYSTEM_BOOT_GRAPHICS_INFORMATION>() as u32,
                &raw mut ret,
            )
        };
        if st != STATUS_SUCCESS
            || ret != size_of::<SYSTEM_BOOT_GRAPHICS_INFORMATION>() as u32
            || bg.FrameBuffer != fb.phys as i64
            || bg.Width != fb.width
            || bg.Height != fb.height
            || bg.PixelStride != fb.stride
        {
            r.fail(
                "display.gop",
                format_args!(
                    "SystemBootGraphicsInformation mismatch: st={st:#x} fb={:#x} {}x{} stride={}",
                    bg.FrameBuffer, bg.Width, bg.Height, bg.PixelStride
                ),
            );
        } else {
            r.ok_with(
                "display.gop",
                format_args!(
                    "{}x{} stride={} fmt={} phys={:#x}",
                    fb.width, fb.height, fb.stride, fb.format, fb.phys
                ),
            );
        }
    }

    // 2. Verify watchdog.sys, dxgkrnl.sys, BasicDisplay.sys, and BasicRender.sys loaded & started.
    let needed = [
        "watchdog.sys",
        "dxgkrnl.sys",
        "basicdisplay.sys",
        "basicrender.sys",
    ];
    let mut missing = Vec::new();
    for name in needed {
        if loader::module_named(name).is_none() {
            missing.push(name);
        }
    }
    if !missing.is_empty() {
        r.fail(
            "display.stack",
            format_args!("missing loaded display modules: {missing:?}"),
        );
        return;
    }

    let running_dxg = driver::running("DXGKrnl").is_some();
    let running_bd = driver::running("BasicDisplay").is_some();
    let running_br = driver::running("BasicRender").is_some();

    let started_nodes: Vec<node::Node> = node::all()
        .into_iter()
        .filter_map(node::get)
        .filter(|n| n.state() == State::Started)
        .collect();
    let pci_vga = started_nodes.iter().any(|n| {
        n.service
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("BasicDisplay"))
    });
    let basic_render = started_nodes.iter().any(|n| {
        n.service
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("BasicRender"))
    });

    if !running_dxg || !running_bd || !running_br || !pci_vga || !basic_render {
        r.fail(
            "display.stack",
            format_args!(
                "dxg={running_dxg} bd={running_bd} br={running_br} pci_vga={pci_vga} basic_render={basic_render}"
            ),
        );
        return;
    }
    r.ok_with(
        "display.stack",
        format_args!(
            "watchdog + dxgkrnl + BasicDisplay (PCI VGA started={pci_vga}) + BasicRender (started={basic_render})"
        ),
    );

    // Loading `condrv.sys` and `win32k*.sys` keeps those subsystem drivers loaded.
    crate::test::keeps_what_it_started();

    // 3. Demand-load `condrv.sys` via `NtSetSystemInformation(132 /* SystemConsoleInformation */)`.
    // SAFETY: class 132 accepts null/0 to demand-load `condrv.sys`.
    let st_con = unsafe { ZwSetSystemInformation(132, core::ptr::null_mut(), 0) };
    let con_loaded = loader::module_named("condrv.sys").is_some();
    let con_running = driver::running("ConDrv").is_some();
    if st_con != STATUS_SUCCESS || !con_loaded || !con_running {
        r.fail(
            "display.condrv",
            format_args!("st={st_con:#x} loaded={con_loaded} running={con_running}"),
        );
    } else {
        r.ok_with(
            "display.condrv",
            format_args!("condrv.sys demand-loaded via class 132"),
        );
    }

    // 4. Load `win32k.sys` (+ `win32kbase.sys` + `win32kfull.sys`) via
    // `NtSetSystemInformation(38 /* SystemExtendServiceTableInformation */)` while
    // attached to a Session-0 user process (whose PEB carries `ApiSetMap` at +0x68,
    // matching how `smss.exe` invokes class 38).
    let host_proc = match crate::process::user::create_suspended_process(
        info,
        "\\SystemRoot\\System32\\nkt.exe",
        "\\SystemRoot\\System32\\nkt.exe",
    ) {
        Ok(p) => p,
        Err(st) => {
            r.fail(
                "display.win32k",
                format_args!("create_suspended_process failed: {st:#x}"),
            );
            return;
        }
    };
    let mut path_u16: Vec<u16> = "\\SystemRoot\\System32\\win32k.sys"
        .encode_utf16()
        .collect();
    let mut us = UNICODE_STRING {
        Length: (path_u16.len() * 2) as u16,
        MaximumLength: (path_u16.len() * 2) as u16,
        Buffer: path_u16.as_mut_ptr(),
    };
    let mut apc_state = core::mem::MaybeUninit::<nk_ntabi::ke::KAPC_STATE>::zeroed();
    // SAFETY: `host_proc` is a live user `EPROCESS` with mapped `PEB.ApiSetMap`.
    let st_w32 = unsafe {
        crate::process::exports::KeStackAttachProcess(host_proc.as_ptr(), apc_state.as_mut_ptr());
        let st =
            ZwSetSystemInformation(38, (&raw mut us).cast(), size_of::<UNICODE_STRING>() as u32);
        crate::process::exports::KeUnstackDetachProcess(apc_state.as_mut_ptr());
        st
    };
    let w32k = loader::module_named("win32k.sys").is_some();
    let w32kbase = loader::module_named("win32kbase.sys").is_some();
    let w32kfull = loader::module_named("win32kfull.sys").is_some();
    if st_w32 != STATUS_SUCCESS || !w32k || !w32kbase || !w32kfull {
        r.fail(
            "display.win32k",
            format_args!(
                "st={st_w32:#x} win32k={w32k} win32kbase={w32kbase} win32kfull={w32kfull}"
            ),
        );
    } else {
        r.ok_with(
            "display.win32k",
            format_args!("win32k.sys + win32kbase.sys + win32kfull.sys loaded via class 38"),
        );
    }
}
