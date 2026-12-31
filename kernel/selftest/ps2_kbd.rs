//! Live unmodified Microsoft PS/2 keyboard stack (`i8042prt.sys` +
//! `kbdclass.sys`) on QEMU q35 i8042, plus direct verification of
//! `IoCreateController`/`IoAllocateController`/`IoFreeController`/`IoDeleteController`
//! and `KdChangeOption`.

use crate::debug::exports::KdChangeOption;
use crate::io::exports::{
    IoAllocateController, IoCreateController, IoDeleteController, IoFreeController,
};
use crate::io::file::{self, OpenRequest};
use crate::kcore::{thread, time};
use crate::lib::bootinfo::BootInfo;
use crate::loader;
use crate::object::handle;
use crate::pnp::interface;
use crate::pnp::node::{self, State};
use crate::test::{Group, Report};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::dma::{DEALLOCATE_OBJECT, KEEP_OBJECT};
use nk_ntabi::io::KEYBOARD_INPUT_DATA;
use nk_ntabi::status::STATUS_SUCCESS;

pub(super) static GROUP: Group = Group {
    names: &["ps2.kbd"],
    run,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[&GROUP];

/// `GUID_DEVINTERFACE_KEYBOARD` = `{884b96c3-56ef-11d1-bc8c-00a0c91405dd}`.
const GUID_DEVINTERFACE_KEYBOARD: [u8; 16] = [
    0xC3, 0x96, 0x4B, 0x88, 0xEF, 0x56, 0xD1, 0x11, 0xBC, 0x8C, 0x00, 0xA0, 0xC9, 0x14, 0x05, 0xDD,
];

const KEY_MAKE: u16 = 0;
const KEY_BREAK: u16 = 1;

/// Unit verification of `Io{Create,Delete,Allocate,Free}Controller` and
/// `KdChangeOption`. Runs on both x86-64 and aarch64.
pub(super) fn controller_unit_test() -> Result<(), &'static str> {
    if KdChangeOption(
        0,
        0,
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    ) != 0xC000_0354u32 as i32
    {
        return Err("KdChangeOption did not return STATUS_DEBUGGER_INACTIVE");
    }

    static ORDER: AtomicU32 = AtomicU32::new(0);
    static STEP1: AtomicU32 = AtomicU32::new(0);
    static STEP2: AtomicU32 = AtomicU32::new(0);
    static SEEN_DEV2: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    static SEEN_CTX2: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    ORDER.store(0, Ordering::Release);
    STEP1.store(0, Ordering::Release);
    STEP2.store(0, Ordering::Release);
    SEEN_DEV2.store(0, Ordering::Release);
    SEEN_CTX2.store(0, Ordering::Release);

    /// # Safety
    /// Called as `DRIVER_CONTROL` by `IoAllocateController` / `IoFreeController`.
    unsafe extern "C" fn keep_cb(
        _dev: *mut c_void,
        _irp: *mut c_void,
        _map: *mut c_void,
        _ctx: *mut c_void,
    ) -> u32 {
        STEP1.store(ORDER.fetch_add(1, Ordering::AcqRel) + 1, Ordering::Release);
        KEEP_OBJECT
    }

    /// # Safety
    /// Called as `DRIVER_CONTROL` by `IoFreeController`.
    unsafe extern "C" fn release_cb(
        dev: *mut c_void,
        _irp: *mut c_void,
        _map: *mut c_void,
        ctx: *mut c_void,
    ) -> u32 {
        SEEN_DEV2.store(dev.addr(), Ordering::Release);
        SEEN_CTX2.store(ctx.addr(), Ordering::Release);
        STEP2.store(ORDER.fetch_add(1, Ordering::AcqRel) + 1, Ordering::Release);
        DEALLOCATE_OBJECT
    }

    let ctrl = IoCreateController(32);
    if ctrl.is_null() {
        return Err("IoCreateController(32) returned null");
    }
    // SAFETY: `ctrl` was returned by `IoCreateController(32)`; `dev1`/`dev2`
    // are stack-allocated zeroed `DEVICE_OBJECT`s providing `Queue` storage.
    unsafe {
        let mut dev1 = core::mem::zeroed::<nk_ntabi::io::DEVICE_OBJECT>();
        let mut dev2 = core::mem::zeroed::<nk_ntabi::io::DEVICE_OBJECT>();
        let ctx2 = core::ptr::without_provenance_mut::<c_void>(0x5A5A_1234);
        if (*ctrl).ControllerExtension.is_null() {
            IoDeleteController(ctrl);
            return Err("IoCreateController(32) left ControllerExtension null");
        }
        // First acquires immediately and returns KEEP_OBJECT.
        IoAllocateController(ctrl, &raw mut dev1, Some(keep_cb), core::ptr::null_mut());
        // Second queues via `dev2.Queue` behind the held controller.
        IoAllocateController(ctrl, &raw mut dev2, Some(release_cb), ctx2);
        if STEP1.load(Ordering::Acquire) != 1 || STEP2.load(Ordering::Acquire) != 0 {
            IoFreeController(ctrl);
            IoDeleteController(ctrl);
            return Err("controller did not queue second waiter while busy");
        }
        // Releasing first dispatches second via `CONTAINING_RECORD(Queue)`.
        IoFreeController(ctrl);
        if STEP2.load(Ordering::Acquire) != 2
            || SEEN_DEV2.load(Ordering::Acquire) != (&raw const dev2).addr()
            || SEEN_CTX2.load(Ordering::Acquire) != ctx2.addr()
        {
            IoDeleteController(ctrl);
            return Err("IoFreeController did not dispatch queued waiter with device/context");
        }
        IoDeleteController(ctrl);
    }
    Ok(())
}

fn wait_until(ms: u64, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = time::interrupt_time() + ms * 10_000;
    while time::interrupt_time() < deadline {
        if pred() {
            return true;
        }
        thread::yield_now();
        time::stall(10_000);
    }
    pred()
}

fn ps2_kbd_live() -> Result<(), &'static str> {
    controller_unit_test()?;

    // Wait for ACPI\PNP0303 (QEMU q35 i8042 PS/2 keyboard) to reach Started.
    let started = wait_until(10_000, || {
        node::all().into_iter().filter_map(node::get).any(|n| {
            n.state() == State::Started && n.instance.to_ascii_uppercase().contains("PNP0303")
        })
    });
    if !started {
        for n in node::all().into_iter().filter_map(node::get) {
            if n.instance.to_ascii_uppercase().contains("PNP03")
                || n.instance.to_ascii_uppercase().contains("ISA")
            {
                kprintln!(
                    "ps2: node {} state={:?} problem={} svc={:?}",
                    n.instance,
                    n.state(),
                    n.problem,
                    n.service
                );
            }
        }
        return Err("ACPI\\PNP0303 PS/2 keyboard did not reach Started");
    }

    // Wait for `kbdclass.sys` to enable `GUID_DEVINTERFACE_KEYBOARD`.
    let mut kbd_link = None;
    let found = wait_until(5_000, || {
        let links = interface::enabled_of(&GUID_DEVINTERFACE_KEYBOARD);
        if let Some(first) = links.into_iter().next() {
            kbd_link = Some(first);
            true
        } else {
            false
        }
    });
    if !found {
        return Err("kbdclass did not enable GUID_DEVINTERFACE_KEYBOARD for i8042prt");
    }
    let link = kbd_link.ok_or("missing keyboard interface link")?;
    kprintln!("ps2: opening keyboard interface {link}");

    let (h, _) = file::open(&OpenRequest::new(&link)).map_err(|st| {
        kprintln!("ps2: open {link} failed: {st:#x}");
        "failed to open PS/2 keyboard interface"
    })?;

    // Trigger host QMP `send-key` sequence (`a` = 0x1E, `b` = 0x30).
    kprintln!("NK-QMP-KEYS seq1");

    let mut events: Vec<(u16, u16)> = Vec::new();
    let deadline = time::interrupt_time() + 10_000 * 10_000;
    let rec_size = core::mem::size_of::<KEYBOARD_INPUT_DATA>();
    let mut buf = alloc::vec![0u8; rec_size * 8];
    while events.len() < 4 && time::interrupt_time() < deadline {
        match file::read(h, &mut buf) {
            Ok(res) if res.status == STATUS_SUCCESS && res.information >= rec_size => {
                let count = res.information / rec_size;
                for i in 0..count {
                    // SAFETY: `i * rec_size + rec_size <= buf.len()`.
                    let rec = unsafe {
                        buf.as_ptr()
                            .add(i * rec_size)
                            .cast::<KEYBOARD_INPUT_DATA>()
                            .read_unaligned()
                    };
                    events.push((rec.MakeCode, rec.Flags & 1));
                }
            }
            Ok(res) => {
                kprintln!(
                    "ps2: read returned status={:#x} info={}",
                    res.status,
                    res.information
                );
                break;
            }
            Err(st) => {
                kprintln!("ps2: read error {st:?}");
                break;
            }
        }
    }
    handle::close(h);

    let want = [
        (0x1Eu16, KEY_MAKE),
        (0x1Eu16, KEY_BREAK),
        (0x30u16, KEY_MAKE),
        (0x30u16, KEY_BREAK),
    ];
    if events.as_slice() != want {
        kprintln!("ps2: got events {events:?}, expected {want:?}");
        return Err("PS/2 keyboard scancodes did not match expected seq1 (a, b)");
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    for drv in ["i8042prt.sys", "kbdclass.sys", "msisadrv.sys"] {
        if loader::boot_file(drv).is_none() {
            r.skip("ps2.kbd", format_args!("module {drv} not provided"));
            return;
        }
    }
    r.check("ps2.kbd", ps2_kbd_live);
}
