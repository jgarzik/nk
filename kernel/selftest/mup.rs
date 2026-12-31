//! Live unmodified Microsoft Multiple UNC Provider (`mup.sys`) verification,
//! plus kernel-level verification of `ExBlockOnAddressPushLock` /
//! `ExUnblockOnAddressPushLockEx`, `FsRtlRegisterMupCalls`, and
//! `RtlUnicodeStringToInt64`.

use crate::executive::exports::{ExBlockOnAddressPushLock, ExUnblockOnAddressPushLockEx};
use crate::io::file::{self, OpenRequest};
use crate::kcore::thread;
use crate::lib::bootinfo::BootInfo;
use crate::loader;
use crate::object::handle;
use crate::test::{Group, Report};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::{STATUS_SUCCESS, STATUS_TIMEOUT};

pub(crate) static GROUP: Group = Group {
    names: &["mup.load"],
    run,
    manual: true,
};

pub(crate) static GROUPS: &[&Group] = &[&GROUP];

/// Exercise `ExBlockOnAddressPushLock` / `ExUnblockOnAddressPushLockEx` and
/// `RtlUnicodeStringToInt64` across both x86-64 and aarch64.
pub(crate) fn address_wait_unit_test() -> Result<(), &'static str> {
    static CELL: AtomicU32 = AtomicU32::new(1);
    static WOKEN: AtomicU32 = AtomicU32::new(0);
    static WAIT_LOCK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    CELL.store(1, Ordering::Release);
    WOKEN.store(0, Ordering::Release);
    WAIT_LOCK.store(0, Ordering::Release);

    // Non-matching compare returns immediately without blocking.
    let mut cmp = 2u32;
    let lock_ptr = (&raw const WAIT_LOCK)
        .cast_mut()
        .cast::<nk_ntabi::ex::EX_PUSH_LOCK>();
    // SAFETY: static lock and local compare value valid for 4 bytes.
    let st = unsafe {
        ExBlockOnAddressPushLock(
            lock_ptr,
            (&raw const CELL).cast_mut().cast(),
            (&raw mut cmp).cast(),
            4,
            core::ptr::null(),
        )
    };
    if st != STATUS_SUCCESS || WAIT_LOCK.load(Ordering::Acquire) != 0 {
        return Err("ExBlockOnAddressPushLock did not return immediately on mismatch");
    }

    // Matching compare with short timeout times out cleanly and clears waiter count.
    cmp = 1;
    let short_timeout = -50_000i64; // 5 ms
    // SAFETY: static lock and local compare value valid for 4 bytes.
    let st_to = unsafe {
        ExBlockOnAddressPushLock(
            lock_ptr,
            (&raw const CELL).cast_mut().cast(),
            (&raw mut cmp).cast(),
            4,
            &raw const short_timeout,
        )
    };
    if st_to != STATUS_TIMEOUT || WAIT_LOCK.load(Ordering::Acquire) != 0 {
        return Err("ExBlockOnAddressPushLock did not time out cleanly on matching value");
    }

    // Helper thread blocks on the shared `WAIT_LOCK`; main thread wakes it via
    // the exact Windows 2-argument `ExUnblockOnAddressPushLockEx(PushLock, 0)`.
    fn waiter(_: usize) {
        let mut c = 1u32;
        let lp = (&raw const WAIT_LOCK)
            .cast_mut()
            .cast::<nk_ntabi::ex::EX_PUSH_LOCK>();
        // SAFETY: `WAIT_LOCK` and `CELL` are static; `c` is local to this thread.
        let st = unsafe {
            ExBlockOnAddressPushLock(
                lp,
                (&raw const CELL).cast_mut().cast(),
                (&raw mut c).cast(),
                4,
                core::ptr::null(),
            )
        };
        if st == STATUS_SUCCESS {
            WOKEN.store(1, Ordering::Release);
        }
    }
    let before_threads = thread::count();
    thread::create(waiter, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)
        .map_err(|_| "failed to spawn address-wait thread")?;
    // Wait until `waiter` has actually queued itself on `WAIT_LOCK` so
    // `ExUnblockOnAddressPushLockEx` exercises the real `KeSetEvent` wakeup
    // path rather than racing before insertion.
    for _ in 0..200 {
        if WAIT_LOCK.load(Ordering::Acquire) != 0 {
            break;
        }
        thread::yield_now();
        crate::kcore::time::stall(2_000);
    }
    if WAIT_LOCK.load(Ordering::Acquire) == 0 {
        CELL.store(2, Ordering::Release);
        // SAFETY: `WAIT_LOCK` is a live static `EX_PUSH_LOCK`.
        unsafe { ExUnblockOnAddressPushLockEx(lock_ptr, 0) };
        thread::settle(before_threads);
        return Err("waiter did not queue on WAIT_LOCK");
    }
    CELL.store(2, Ordering::Release);
    // SAFETY: `WAIT_LOCK` is a live static `EX_PUSH_LOCK`.
    unsafe { ExUnblockOnAddressPushLockEx(lock_ptr, 0) };
    thread::settle(before_threads);
    if WOKEN.load(Ordering::Acquire) != 1 || WAIT_LOCK.load(Ordering::Acquire) != 0 {
        return Err("ExUnblockOnAddressPushLockEx did not wake blocked waiter cleanly");
    }

    // Check `RtlUnicodeStringToInt64` kernel export.
    let wide: Vec<u16> = "0x1234abcd".encode_utf16().collect();
    let us = UNICODE_STRING {
        Length: (wide.len() * 2) as u16,
        MaximumLength: (wide.len() * 2) as u16,
        Buffer: wide.as_ptr().cast_mut(),
    };
    let mut out = 0i64;
    let mut end = core::ptr::null();
    // SAFETY: valid `UNICODE_STRING` and stack outputs.
    let st_i64 = unsafe {
        crate::rtl::exports::RtlUnicodeStringToInt64(&raw const us, 0, &raw mut out, &raw mut end)
    };
    if st_i64 != STATUS_SUCCESS || out != 0x1234_ABCD || end.is_null() {
        return Err("RtlUnicodeStringToInt64 returned wrong result");
    }
    Ok(())
}

fn exists(name: &str) -> bool {
    let wide: Vec<u16> = name.encode_utf16().collect();
    crate::object::lookup(None, &wide).is_ok_and(|(_, rest)| rest.is_empty())
}

fn mup_live() -> Result<(), &'static str> {
    if !crate::io::service::running("Mup") {
        return Err("Mup boot service is not running");
    }
    if !exists("\\Device\\Mup") {
        return Err("mup.sys did not create \\Device\\Mup");
    }
    if !crate::fsrtl::mup_calls_registered() {
        return Err("mup.sys did not register with FsRtlRegisterMupCalls");
    }
    // Open `\Device\Mup` directly to exercise live `IRP_MJ_CREATE` + `IRP_MJ_CLOSE`.
    let (h, _) = file::open(&OpenRequest::new("\\Device\\Mup")).map_err(|st| {
        kprintln!("mup: open \\Device\\Mup failed: {st:#x}");
        "failed to open \\Device\\Mup"
    })?;
    handle::close(h);
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if loader::boot_file("mup.sys").is_none() {
        r.skip("mup.load", format_args!("module mup.sys not provided"));
        return;
    }
    r.check("mup.load", mup_live);
}
