//! WDDM display stack bring-up proof: UEFI GOP handoff, `SystemBootGraphicsInformation`
//! (class 126), `watchdog.sys`, `dxgkrnl.sys`, `BasicDisplay.sys` (bound to QEMU
//! `-vga std` `PCI\CC_0300`), and `BasicRender.sys` (`ROOT\BasicRender`).

use crate::io::driver;
use crate::ldr;
use crate::pnp::node::{self, State};
use crate::svc::zw::ZwQuerySystemInformation;
use crate::test::{Group, Report};
use alloc::vec::Vec;
use nk_bootinfo::BootInfo;
use nk_ntabi::status::STATUS_SUCCESS;
use nk_ntabi::sysinfo::{SYSTEM_BOOT_GRAPHICS_INFORMATION, SYSTEM_BOOT_GRAPHICS_INFORMATION_CLASS};

pub static GROUP: Group = Group {
    names: &["display.gop", "display.stack"],
    run,
    manual: true,
};

pub static GROUPS: &[&Group] = &[&GROUP];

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
        if ldr::module_named(name).is_none() {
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
        .filter(|n| n.state == State::Started)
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
}
